package org.cloudfoundry.identity.uaa.zone;

import org.cloudfoundry.identity.uaa.audit.event.SystemDeletable;
import org.cloudfoundry.identity.uaa.authentication.UaaPrincipal;
import org.cloudfoundry.identity.uaa.client.InvalidClientDetailsException;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtCredential;
import org.cloudfoundry.identity.uaa.oauth.client.ClientSecretMetadata;
import org.cloudfoundry.identity.uaa.oauth.common.util.DefaultJdbcListFactory;
import org.cloudfoundry.identity.uaa.oauth.common.util.JdbcListFactory;
import org.cloudfoundry.identity.uaa.provider.ClientAlreadyExistsException;
import org.cloudfoundry.identity.uaa.provider.NoSuchClientException;
import org.cloudfoundry.identity.uaa.resources.ResourceMonitor;
import org.cloudfoundry.identity.uaa.security.ContextSensitiveOAuth2SecurityExpressionMethods;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.UaaUrlUtils;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.dao.InvalidDataAccessResourceUsageException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.JdbcUtils;
import org.springframework.jdbc.support.MetaDataAccessException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidClientException;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import tools.jackson.core.type.TypeReference;

import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

import static java.util.Collections.emptySet;
import static org.cloudfoundry.identity.uaa.oauth.client.ClientConstants.REQUIRED_USER_GROUPS;
import static org.springframework.util.StringUtils.collectionToCommaDelimitedString;
import static org.springframework.util.StringUtils.commaDelimitedListToSet;

/**
 * A copy of JdbcClientDetailsService but with IdentityZone awareness
 */
@Component("jdbcClientDetailsService")
public class MultitenantJdbcClientDetailsService extends MultitenantClientServices implements
        ResourceMonitor<ClientDetails>,
        SystemDeletable {

    protected static final Logger logger = LoggerFactory.getLogger(MultitenantJdbcClientDetailsService.class);

    private static final String GET_CREATED_BY_SQL =
            "select created_by from oauth_client_details where client_id=? and identity_zone_id=?";

    /** DB columns for client row after {@code client_jwt_config} (insert/update share this tail). */
    private static final String CLIENT_DATA_FIELDS =
            "resource_ids, scope, " +
                    "authorized_grant_types, web_server_redirect_uri, authorities, access_token_validity, " +
                    "refresh_token_validity, additional_information, autoapprove, lastmodified, required_user_groups";

    private static final String CLIENT_FIELDS_FOR_UPDATE = "client_jwt_config, " + CLIENT_DATA_FIELDS;

    private static final String CLIENT_FIELDS = "client_secret, client_jwt_config, " + CLIENT_DATA_FIELDS;

    private static final String BASE_FIND_STATEMENT =
            "select client_id, " + CLIENT_FIELDS + " from oauth_client_details";

    private static final String DEFAULT_FIND_STATEMENT =
            BASE_FIND_STATEMENT + " where identity_zone_id = :identityZoneId order by client_id";

    private static final String DEFAULT_SELECT_STATEMENT =
            BASE_FIND_STATEMENT + " where client_id = ? and identity_zone_id = ?";

    private static final String SINGLE_SELECT_STATEMENT =
            "select client_id from oauth_client_details where client_id = ? and identity_zone_id = ?";

    private static final String DEFAULT_INSERT_STATEMENT =
            "insert into oauth_client_details (" + CLIENT_FIELDS
                    + ", client_id, identity_zone_id, created_by, client_secret_metadata) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

    private static final String BASE_UPDATE_STATEMENT =
            "update oauth_client_details set ";

    private static final String DEFAULT_UPDATE_STATEMENT =
            BASE_UPDATE_STATEMENT + CLIENT_FIELDS_FOR_UPDATE.replace(", ", "=?, ")
                    + "=? where client_id = ? and identity_zone_id = ?";

    // The version also serializes concurrent legacy-ID initialization; the hash comparison covers older writers
    // that do not advance the version. MySQL needs a byte-exact comparison of bcrypt hashes.
    private static final String UPDATE_CLIENT_SECRETS_STATEMENT = """
            update oauth_client_details set client_secret = ?, client_secret_metadata = ?, secret_version = secret_version + 1
            where client_id = ? and identity_zone_id = ? and secret_version = ?
            and client_secret is not distinct from ?""";

    private static final String UPDATE_CLIENT_SECRETS_HSQLDB_STATEMENT =
            UPDATE_CLIENT_SECRETS_STATEMENT.replace("from ?", "from cast(? as varchar(256))");

    private static final String UPDATE_CLIENT_SECRETS_MYSQL_STATEMENT =
            UPDATE_CLIENT_SECRETS_STATEMENT.replace("client_secret is not distinct from ?",
                    "cast(convert(client_secret using utf8mb4) as binary) <=> cast(convert(? using utf8mb4) as binary)");

    private static final int MAX_SECRET_UPDATE_ATTEMPTS = 5;

    private static final String DEFAULT_UPDATE_CLIENT_JWT_CONFIG_STATEMENT =
            BASE_UPDATE_STATEMENT + "client_jwt_config = ? where client_id = ? and identity_zone_id = ?";

    static final String SELECT_CLIENT_JWT_STATE_STATEMENT =
            "select client_jwt_config, additional_information from oauth_client_details where client_id = ? and identity_zone_id = ?";

    // Both credential stores must still match the same snapshot before either is written. The comparisons are
    // null-safe because client_jwt_config and additional_information can both be null.
    static final String UPDATE_UNCHANGED_CLIENT_JWT_STATE_STATEMENT = """
            update oauth_client_details set client_jwt_config = ?, additional_information = ?
            where client_id = ? and identity_zone_id = ?
            and client_jwt_config is not distinct from ?
            and additional_information is not distinct from ?""";

    // HSQLDB cannot compare CLOBs directly and needs explicit parameter types for IS NOT DISTINCT FROM.
    // Its maximum VARCHAR length covers every snapshot that can be read into a Java String without truncation.
    static final String UPDATE_UNCHANGED_CLIENT_JWT_STATE_HSQLDB_STATEMENT = """
            update oauth_client_details set client_jwt_config = ?, additional_information = ?
            where client_id = ? and identity_zone_id = ?
            and cast(client_jwt_config as varchar(2147483647)) is not distinct from cast(? as varchar(2147483647))
            and additional_information is not distinct from cast(? as varchar(4096))""";

    // MySQL and MariaDB compare two strings by the collation of the column, and the default one ignores case and accents
    // (older ones also trailing spaces). This one compares the two values as their UTF-8 bytes, whatever the character
    // set of the column and of the connection.
    static final String UPDATE_UNCHANGED_CLIENT_JWT_STATE_BYTE_EXACT_STATEMENT = """
            update oauth_client_details set client_jwt_config = ?, additional_information = ?
            where client_id = ? and identity_zone_id = ?
            and cast(convert(client_jwt_config using utf8mb4) as binary)
            <=> cast(convert(? using utf8mb4) as binary)
            and cast(convert(additional_information using utf8mb4) as binary)
            <=> cast(convert(? using utf8mb4) as binary)""";

    private static final int MAX_CLIENT_JWT_DELETE_ATTEMPTS = 5;
    private static final int AUTO_APPROVE_COLUMN_LENGTH = 1024;

    static final String DEFAULT_DELETE_STATEMENT =
            "delete from oauth_client_details where client_id = ? and identity_zone_id = ?";

    private static final String DELETE_CLIENTS_BY_ZONE =
            "delete from oauth_client_details where identity_zone_id = ?";
    private static final String NO_CLIENT_FOUND_WITH_ID = "No client found with id = ";

    private RowMapper<ClientDetails> rowMapper = new ClientDetailsRowMapper();

    private String selectClientDetailsSql = DEFAULT_SELECT_STATEMENT;

    private final PasswordEncoder passwordEncoder;

    private final JdbcTemplate jdbcTemplate;

    private JdbcListFactory listFactory;

    // Chosen on first use by the database, see updateUnchangedClientJwtStateStatement().
    private volatile String cachedUpdateUnchangedClientJwtStateStatement;

    private volatile String cachedUpdateClientSecretsStatement;

    public MultitenantJdbcClientDetailsService(
            final NamedParameterJdbcTemplate jdbcTemplate,
            final IdentityZoneManager identityZoneManager,
            final @Qualifier("cachingPasswordEncoder") PasswordEncoder passwordEncoder) {
        super(identityZoneManager);
        Assert.notNull(jdbcTemplate, "JDbcTemplate required");
        this.jdbcTemplate = jdbcTemplate.getJdbcTemplate();
        this.listFactory = new DefaultJdbcListFactory(jdbcTemplate);
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public ClientDetails loadClientByClientId(String clientId, String zoneId) throws InvalidClientException {
        ClientDetails details;
        try {
            details = jdbcTemplate.queryForObject(selectClientDetailsSql, new ClientDetailsRowMapper(), clientId, zoneId);
        } catch (EmptyResultDataAccessException | DataIntegrityViolationException _) {
            throw new NoSuchClientException("No client with requested id: " + clientId);
        }

        return details;
    }

    @Override
    public void addClientDetails(ClientDetails clientDetails, String zoneId) throws ClientAlreadyExistsException {
        if (exists(clientDetails.getClientId(), zoneId)) {
            throw new ClientAlreadyExistsException("Client already exists: " + clientDetails.getClientId());
        }
        jdbcTemplate.update(DEFAULT_INSERT_STATEMENT, getInsertClientDetailsFields(clientDetails, zoneId));
    }

    private boolean exists(String clientId, String zoneId) {
        List<String> idResults = jdbcTemplate.queryForList(SINGLE_SELECT_STATEMENT, String.class, clientId, zoneId);
        return idResults != null && idResults.size() == 1;
    }

    @Override
    public void updateClientDetails(ClientDetails clientDetails, String zoneId) throws NoSuchClientException {
        int count = jdbcTemplate.update(DEFAULT_UPDATE_STATEMENT, getFieldsForUpdate(clientDetails, zoneId));
        if (count != 1) {
            throw new NoSuchClientException(NO_CLIENT_FOUND_WITH_ID + clientDetails.getClientId() + " in identity zone id=" + zoneId);
        }
    }

    @Override
    public void updateClientSecret(String clientId, String secret, String zoneId) throws NoSuchClientException {
        replaceClientSecrets(clientId, secret == null ? List.of() : List.of(secret), zoneId);
    }

    @Override
    public void replaceClientSecrets(String clientId, List<String> secrets, String zoneId) throws NoSuchClientException {
        if (secrets.size() > 2) {
            throw new InvalidClientDetailsException("client cannot have more than two secrets.");
        }
        List<String> encoded = secrets.stream().map(passwordEncoder::encode).toList();
        updateClientSecrets(clientId, zoneId, existing -> {
            List<StoredClientSecret> remaining = new ArrayList<>(existing);
            List<StoredClientSecret> result = new ArrayList<>();
            long now = System.currentTimeMillis();
            for (int i = 0; i < secrets.size(); i++) {
                List<StoredClientSecret> matching = matchingActiveSecrets(secrets.get(i), existing);
                // Retain each ID at most once, but share the history of all entries matching the secret value.
                StoredClientSecret retained = matching.stream()
                        .filter(remaining::contains)
                        .findFirst().orElse(null);
                Long activatedAt = earliestActivationTime(matching, now);
                result.add(retained == null ? newStoredSecret(encoded.get(i), activatedAt) :
                        new StoredClientSecret(encoded.get(i), new ClientSecretMetadata(retained.metadata().id(), activatedAt)));
                remaining.remove(retained);
            }
            return result;
        });
    }

    private List<StoredClientSecret> matchingActiveSecrets(String secret, List<StoredClientSecret> existing) {
        return existing.stream().filter(value -> matchesActiveSecret(secret, value.encodedSecret())).toList();
    }

    private static Long earliestActivationTime(List<StoredClientSecret> matching, long now) {
        if (matching.isEmpty()) {
            return now;
        }
        long earliest = Long.MAX_VALUE;
        for (StoredClientSecret secret : matching) {
            Long activatedAt = secret.metadata().activatedAt();
            if (activatedAt == null) {
                // An unknown age must not become known just because the same value is submitted again.
                return null;
            }
            earliest = Math.min(earliest, activatedAt);
        }
        return earliest;
    }

    private boolean matchesActiveSecret(String secret, String encoded) {
        try {
            return passwordEncoder.matches(secret, encoded);
        } catch (IllegalArgumentException _) {
            // An administrator must still be able to replace an unusable stored credential.
            return false;
        }
    }

    @Override
    public void updateClientJwtConfig(String clientId, String keyConfig, String zoneId) throws NoSuchClientException {
        int count = jdbcTemplate.update(DEFAULT_UPDATE_CLIENT_JWT_CONFIG_STATEMENT, keyConfig, clientId, zoneId);
        if (count != 1) {
            throw new NoSuchClientException(NO_CLIENT_FOUND_WITH_ID + clientId);
        }
    }

    @Override
    public void removeClientDetails(String clientId, String zoneId) throws NoSuchClientException {
        deleteByClient(clientId, zoneId);
    }

    public List<ClientDetails> listClientDetails(String zoneId) {
        return listFactory.getList(DEFAULT_FIND_STATEMENT, Collections.singletonMap("identityZoneId", zoneId), rowMapper);
    }

    public List<ClientJwtConfigRow> listClientJwtConfigs() {
        return jdbcTemplate.query("""
                select identity_zone_id, client_id, client_jwt_config from oauth_client_details
                where client_jwt_config is not null
                order by identity_zone_id, client_id
                """, (rs, _) -> new ClientJwtConfigRow(rs.getString("identity_zone_id"),
                rs.getString("client_id"), rs.getString("client_jwt_config")));
    }

    public record ClientJwtConfigRow(String zoneId, String clientId, String config) {
    }

    private Object[] getInsertClientDetailsFields(ClientDetails clientDetails, String zoneId) {
        Object[] fieldValues = getClientRowFieldValues(clientDetails, zoneId);
        Object[] clientDetailFieldsForUpdate = new Object[fieldValues.length + 4];
        System.arraycopy(fieldValues, 0, clientDetailFieldsForUpdate, 2, fieldValues.length);
        clientDetailFieldsForUpdate[0] =
                clientDetails.getClientSecret() != null ?
                        passwordEncoder.encode(clientDetails.getClientSecret()) :
                        null;
        clientDetailFieldsForUpdate[1] = clientDetails instanceof UaaClientDetails ucd ? ucd.getClientJwtConfig() : null;
        clientDetailFieldsForUpdate[clientDetailFieldsForUpdate.length - 2] = getUserId();
        String encoded = (String) clientDetailFieldsForUpdate[0];
        clientDetailFieldsForUpdate[clientDetailFieldsForUpdate.length - 1] = JsonUtils.writeValueAsString(
                encoded == null ? List.of() : List.of(newStoredSecret(encoded, System.currentTimeMillis())));
        return clientDetailFieldsForUpdate;
    }

    private Object[] getFieldsForUpdate(ClientDetails clientDetails, String zoneId) {
        String clientJwt = clientDetails instanceof UaaClientDetails ucd ? ucd.getClientJwtConfig() : null;
        Object[] withoutJwt = getClientRowFieldValues(clientDetails, zoneId);
        Object[] withClientJwt = new Object[withoutJwt.length + 1];
        withClientJwt[0] = clientJwt;
        System.arraycopy(withoutJwt, 0, withClientJwt, 1, withoutJwt.length);
        return withClientJwt;
    }

    /** resource_ids through required_user_groups plus client_id, zone_id (update prepends client_jwt_config). */
    private Object[] getClientRowFieldValues(ClientDetails clientDetails, String zoneId) {

        Map<String, Object> additionalInformation = new HashMap<>(clientDetails.getAdditionalInformation());
        String autoApprove = storeAutoApproveScopes(clientDetails, additionalInformation);
        additionalInformation.remove("resource_ids");
        Collection<String> requiredGroups = (Collection<String>) additionalInformation.remove(REQUIRED_USER_GROUPS);

        String json;
        try {

            json = JsonUtils.writeValueAsString(additionalInformation);
        } catch (Exception e) {
            logger.warn("Could not serialize additional information: {}", clientDetails, e);
            throw new InvalidDataAccessResourceUsageException("Could not serialize additional information:" + clientDetails.getClientId(), e);
        }

        return new Object[]{
                collectionToString(clientDetails.getResourceIds()),
                collectionToString(clientDetails.getScope()),
                collectionToString(clientDetails.getAuthorizedGrantTypes()),
                collectionToString(clientDetails.getRegisteredRedirectUri()),
                collectionToString(clientDetails.getAuthorities()),
                clientDetails.getAccessTokenValiditySeconds(),
                clientDetails.getRefreshTokenValiditySeconds(),
                json,
                autoApprove,
                new Timestamp(System.currentTimeMillis()),
                collectionToString(requiredGroups),
                clientDetails.getClientId(),
                zoneId
        };
    }

    private String collectionToString(Collection<?> collection) {
        if (collection == null || collection.isEmpty()) {
            return null;
        } else {
            return collectionToCommaDelimitedString(collection);
        }
    }

    private String storeAutoApproveScopes(ClientDetails clientDetails, Map<String, Object> additionalInformation) {
        Object legacyAutoApprove = additionalInformation.remove(ClientConstants.AUTO_APPROVE);
        if (clientDetails.isAutoApprove("true")) {
            return "true"; // all scopes autoapproved
        }
        Set<String> scopes = new HashSet<>();
        for (String scope : clientDetails.getScope()) {
            if (clientDetails.isAutoApprove(scope)) {
                scopes.add(scope);
            }
        }
        String typedScopes = collectionToCommaDelimitedString(scopes);
        boolean typedScopesFit = canStoreApprovalScopes(typedScopes, scopes);
        mergeLegacyAutoApprove(scopes, legacyAutoApprove);
        if (scopes.contains("true")) {
            return "true";
        }
        String serialized = collectionToCommaDelimitedString(scopes);
        if (canStoreApprovalScopes(serialized, scopes)) {
            return serialized;
        }
        // Preserve an existing split when merging into either column alone could exceed its capacity.
        if (legacyAutoApprove != null && typedScopesFit) {
            additionalInformation.put(ClientConstants.AUTO_APPROVE, legacyAutoApprove);
            return typedScopes;
        }
        additionalInformation.put(ClientConstants.AUTO_APPROVE, scopes);
        return "";
    }

    private static boolean canStoreApprovalScopes(String serialized, Set<String> scopes) {
        // The dedicated column is VARCHAR(1024) and cannot escape commas in scope names.
        return serialized.length() <= AUTO_APPROVE_COLUMN_LENGTH && commaDelimitedListToSet(serialized).equals(scopes);
    }

    private static void mergeLegacyAutoApprove(Set<String> scopes, Object legacyAutoApprove) {
        if (Boolean.TRUE.equals(legacyAutoApprove) || "true".equals(legacyAutoApprove)) {
            scopes.add("true");
        } else if (legacyAutoApprove instanceof Collection<?> legacyScopes) {
            for (Object scope : legacyScopes) {
                if (scope instanceof String scopeName) {
                    scopes.add(scopeName);
                }
            }
        }
    }

    public static void readClientMetadata(UaaClientDetails details, String json, String storedAutoApprove) {
        Set<String> scopes = commaDelimitedListToSet(storedAutoApprove);
        if (json != null) {
            try {
                Map<String, Object> additionalInformation = JsonUtils.readValue(json, new TypeReference<>() {});
                mergeLegacyAutoApprove(scopes, additionalInformation.remove(ClientConstants.AUTO_APPROVE));
                additionalInformation.remove("resource_ids");
                details.setAdditionalInformation(additionalInformation);
            } catch (Exception e) {
                logger.warn("Could not decode JSON for additional information: {}", details, e);
            }
        }
        details.setAutoApproveScopes(scopes);
    }

    @Override
    public int deleteByIdentityZone(String zoneId) {
        return jdbcTemplate.update(DELETE_CLIENTS_BY_ZONE, zoneId);
    }

    @Override
    public int deleteByClient(String clientId, String zoneId) {
        int count = jdbcTemplate.update(DEFAULT_DELETE_STATEMENT, clientId, zoneId);
        if (count == 0) {
            throw new NoSuchClientException(NO_CLIENT_FOUND_WITH_ID + clientId);
        }
        return count;
    }

    @Override
    public Logger getLogger() {
        return logger;
    }

    @Override
    public void addClientSecret(String clientId, String newSecret, String zoneId) throws NoSuchClientException {
        String encodedNewSecret = passwordEncoder.encode(newSecret);
        updateClientSecrets(clientId, zoneId, existing -> {
            if (existing.size() >= 2) {
                throw new InvalidClientDetailsException("client already has two secrets.");
            }
            List<StoredClientSecret> result = new ArrayList<>(existing);
            result.add(newStoredSecret(encodedNewSecret,
                    earliestActivationTime(matchingActiveSecrets(newSecret, existing), System.currentTimeMillis())));
            return result;
        });
    }

    @Override
    public void deleteClientSecret(String clientId, String zoneId) throws NoSuchClientException {
        updateClientSecrets(clientId, zoneId, existing -> {
            if (existing.size() != 2) {
                throw new InvalidClientDetailsException("client secret is either empty or client has only one secret.");
            }
            return List.of(existing.get(1));
        });
    }

    @Override
    public List<ClientSecretMetadata> getClientSecretMetadata(String clientId, String zoneId) {
        return updateClientSecrets(clientId, zoneId, UnaryOperator.identity());
    }

    private static StoredClientSecret newStoredSecret(String encoded, Long activatedAt) {
        return new StoredClientSecret(encoded, new ClientSecretMetadata(UUID.randomUUID().toString(), activatedAt));
    }

    // Kept separate from the public DTO: encoded secrets must never be returned by the API.
    private record StoredClientSecret(String encodedSecret, ClientSecretMetadata metadata) {
    }

    private record ClientSecretState(String encodedSecrets, String metadata, long version) {
        List<StoredClientSecret> activeSecrets() {
            List<StoredClientSecret> stored = metadata == null ? new ArrayList<>() :
                    new ArrayList<>(JsonUtils.readValue(metadata, new TypeReference<List<StoredClientSecret>>() { }));
            if (!StringUtils.hasLength(encodedSecrets)) {
                return List.of();
            }
            // Older nodes can change secrets without updating metadata. Match by the stored hash, not position,
            // so deleting the first secret keeps the second one's identity and age even across a rolling upgrade.
            return Arrays.stream(encodedSecrets.split(" "))
                    .map(encoded -> takeMatchingSecret(encoded, stored))
                    .toList();
        }

        private static StoredClientSecret takeMatchingSecret(String encoded, List<StoredClientSecret> stored) {
            for (int i = 0; i < stored.size(); i++) {
                if (withoutBcryptPrefix(encoded).equals(withoutBcryptPrefix(stored.get(i).encodedSecret()))) {
                    return new StoredClientSecret(encoded, stored.remove(i).metadata());
                }
            }
            return newStoredSecret(encoded, null);
        }

        private static String withoutBcryptPrefix(String encoded) {
            // Bootstrap can add this encoder marker without changing the credential itself.
            return encoded.startsWith("{bcrypt}") ? encoded.substring("{bcrypt}".length()) : encoded;
        }
    }

    private List<ClientSecretMetadata> updateClientSecrets(String clientId, String zoneId,
            UnaryOperator<List<StoredClientSecret>> change) {
        // MySQL's default REPEATABLE_READ can otherwise keep returning a stale snapshot in batch transactions.
        // A locking read sees the current row and holds it until the caller commits or rolls back.
        String select = """
                select client_secret, client_secret_metadata, secret_version from oauth_client_details
                where client_id = ? and identity_zone_id = ?"""
                + (TransactionSynchronizationManager.isActualTransactionActive() ? " for update" : "");
        for (int attempt = 0; attempt < MAX_SECRET_UPDATE_ATTEMPTS; attempt++) {
            ClientSecretState state;
            try {
                state = jdbcTemplate.queryForObject(select,
                        (rs, _) -> new ClientSecretState(rs.getString(1), rs.getString(2), rs.getLong(3)), clientId, zoneId);
            } catch (EmptyResultDataAccessException _) {
                throw new NoSuchClientException("No client with requested id: " + clientId);
            }
            List<StoredClientSecret> active = state.activeSecrets();
            List<StoredClientSecret> result = change.apply(active);
            String encoded = result.equals(active) ? state.encodedSecrets() : result.isEmpty() ? null :
                    result.stream().map(StoredClientSecret::encodedSecret).collect(Collectors.joining(" "));
            String metadata = JsonUtils.writeValueAsString(result);
            if ((Objects.equals(encoded, state.encodedSecrets()) && metadata.equals(state.metadata()))
                    || jdbcTemplate.update(updateClientSecretsStatement(), encoded, metadata,
                            clientId, zoneId, state.version(), state.encodedSecrets()) == 1) {
                return result.stream().map(StoredClientSecret::metadata).toList();
            }
        }
        throw new OptimisticLockingFailureException("Client secrets changed concurrently; retry the request");
    }

    private String updateClientSecretsStatement() {
        if (cachedUpdateClientSecretsStatement == null) {
            try {
                String database = JdbcUtils.extractDatabaseMetaData(jdbcTemplate.getDataSource(), DatabaseMetaData::getDatabaseProductName);
                cachedUpdateClientSecretsStatement = switch (database) {
                    case "MySQL", "MariaDB" -> UPDATE_CLIENT_SECRETS_MYSQL_STATEMENT;
                    case "HSQL Database Engine" -> UPDATE_CLIENT_SECRETS_HSQLDB_STATEMENT;
                    default -> UPDATE_CLIENT_SECRETS_STATEMENT;
                };
            } catch (MetaDataAccessException e) {
                throw new DataAccessResourceFailureException("Could not determine the database product", e);
            }
        }
        return cachedUpdateClientSecretsStatement;
    }

    @Override
    public void addClientJwtConfig(String clientId, String keyConfig, String zoneId, boolean overwrite) throws NoSuchClientException {
        ClientJwtConfiguration clientJwtConfiguration = ClientJwtConfiguration.parse(keyConfig);
        if (clientJwtConfiguration != null) {
            UaaClientDetails uaaUaaClientDetails = (UaaClientDetails) loadClientByClientId(clientId, zoneId);
            ClientJwtConfiguration existingConfig = ClientJwtConfiguration.readValue(uaaUaaClientDetails);
            ClientJwtConfiguration result = ClientJwtConfiguration.merge(existingConfig, clientJwtConfiguration, overwrite);
            if (result != null) {
                updateClientJwtConfig(clientId, JsonUtils.writeValueAsString(result), zoneId);
            }
        } else {
            throw new InvalidClientDetailsException("Invalid jwt configuration configuration");
        }
    }

    @Override
    public void addClientJwtCredential(String clientId, ClientJwtCredential keyConfig, String zoneId, boolean overwrite)
            throws NoSuchClientException {
        UaaClientDetails uaaUaaClientDetails = (UaaClientDetails) loadClientByClientId(clientId, zoneId);
        ClientJwtConfiguration existingConfig = uaaUaaClientDetails != null ? ClientJwtConfiguration.readValue(uaaUaaClientDetails) : null;
        ClientJwtConfiguration clientJwtConfiguration = new ClientJwtConfiguration(List.of(keyConfig));
        ClientJwtConfiguration result = ClientJwtConfiguration.merge(existingConfig, clientJwtConfiguration, overwrite);
        if (result != null) {
            updateClientJwtConfig(clientId, JsonUtils.writeValueAsString(result), zoneId);
        }
    }

    @Override
    public void deleteClientJwtConfig(String clientId, String keyConfig, String zoneId) throws NoSuchClientException {
        ClientJwtConfiguration clientJwtConfiguration;
        if (UaaUrlUtils.isUrl(keyConfig)) {
            clientJwtConfiguration = ClientJwtConfiguration.parse(keyConfig);
        } else {
            clientJwtConfiguration = new ClientJwtConfiguration(keyConfig, null);
        }
        if (clientJwtConfiguration != null) {
            UaaClientDetails uaaUaaClientDetails = (UaaClientDetails) loadClientByClientId(clientId, zoneId);
            ClientJwtConfiguration result = ClientJwtConfiguration.delete(ClientJwtConfiguration.readValue(uaaUaaClientDetails), clientJwtConfiguration);
            updateClientJwtConfig(clientId, result != null ? JsonUtils.writeValueAsString(result) : null, zoneId);
        } else {
            throw new InvalidClientDetailsException("Invalid jwt configuration configuration");
        }
    }

    @Override
    public void deleteClientJwtCredential(String clientId, ClientJwtCredential keyConfig, String zoneId) throws NoSuchClientException {
        ClientJwtConfiguration clientJwtConfiguration = new ClientJwtConfiguration(List.of(keyConfig));
        for (int attempt = 0; attempt < MAX_CLIENT_JWT_DELETE_ATTEMPTS; attempt++) {
            ClientJwtState stored = readClientJwtState(clientId, zoneId);
            ClientJwtConfiguration result = ClientJwtConfiguration.delete(
                    ClientJwtConfiguration.readValue(stored.clientJwtConfig()), clientJwtConfiguration);
            String clientJwtConfig = result != null ? JsonUtils.writeValueAsString(result) : null;
            String additionalInformation = withoutOlderJwtCredential(stored.additionalInformation(), keyConfig);
            if (additionalInformation == null) {
                additionalInformation = stored.additionalInformation();
            }
            if (Objects.equals(clientJwtConfig, stored.clientJwtConfig())
                    && Objects.equals(additionalInformation, stored.additionalInformation())) {
                return;
            }
            // A concurrent writer invalidates the entire snapshot. Re-read and reapply the deletion rather than
            // letting the two stores retain different deletions and restore credentials when merged for authentication.
            if (jdbcTemplate.update(updateUnchangedClientJwtStateStatement(), clientJwtConfig, additionalInformation,
                    clientId, zoneId, stored.clientJwtConfig(), stored.additionalInformation()) == 1) {
                return;
            }
        }
        throw new OptimisticLockingFailureException("Client JWT configuration changed concurrently; retry the request");
    }

    private record ClientJwtState(String clientJwtConfig, String additionalInformation) {
    }

    private ClientJwtState readClientJwtState(String clientId, String zoneId) {
        try {
            return jdbcTemplate.queryForObject(SELECT_CLIENT_JWT_STATE_STATEMENT,
                    (rs, _) -> new ClientJwtState(rs.getString(1), rs.getString(2)), clientId, zoneId);
        } catch (EmptyResultDataAccessException _) {
            throw new NoSuchClientException("No client with requested id: " + clientId);
        }
    }

    private String updateUnchangedClientJwtStateStatement() {
        String statement = cachedUpdateUnchangedClientJwtStateStatement;
        if (statement == null) {
            try {
                statement = updateUnchangedClientJwtStateStatementFor(
                        JdbcUtils.extractDatabaseMetaData(jdbcTemplate.getDataSource(), DatabaseMetaData::getDatabaseProductName));
            } catch (MetaDataAccessException e) {
                throw new DataAccessResourceFailureException("Could not determine the database product", e);
            }
            cachedUpdateUnchangedClientJwtStateStatement = statement;
        }
        return statement;
    }

    /**
     * Chooses a complete statement; it never builds one. MySQL and MariaDB get a byte-exact comparison independent
     * of column collation, HSQLDB casts its CLOB column to VARCHAR, and PostgreSQL uses the standard comparison.
     */
    static String updateUnchangedClientJwtStateStatementFor(String databaseProductName) {
        if ("MySQL".equalsIgnoreCase(databaseProductName) || "MariaDB".equalsIgnoreCase(databaseProductName)) {
            return UPDATE_UNCHANGED_CLIENT_JWT_STATE_BYTE_EXACT_STATEMENT;
        }
        if ("HSQL Database Engine".equalsIgnoreCase(databaseProductName)) {
            return UPDATE_UNCHANGED_CLIENT_JWT_STATE_HSQLDB_STATEMENT;
        }
        return UPDATE_UNCHANGED_CLIENT_JWT_STATE_STATEMENT;
    }

    /**
     * Older UAA versions kept federated credentials as jwt_creds in the additional information, at the top level or in
     * a client_jwt_config map. They are still in effect (see UaaClient), so a delete removes the credential there too.
     * Other entries and keys stay as they are.
     *
     * @return the additional information without the credential, or null if it does not contain the credential
     */
    private static String withoutOlderJwtCredential(String storedAdditionalInformation, ClientJwtCredential credential) {
        if (!StringUtils.hasText(storedAdditionalInformation)) {
            return null;
        }
        Map<String, Object> additionalInformation;
        try {
            additionalInformation = JsonUtils.readValue(storedAdditionalInformation, new TypeReference<LinkedHashMap<String, Object>>() {
            });
        } catch (JsonUtils.JsonUtilException _) {
            // not read for client authentication either
            return null;
        }
        if (additionalInformation == null) {
            return null;
        }
        boolean removed = removeJwtCredential(additionalInformation, credential);
        if (additionalInformation.get("client_jwt_config") instanceof Map<?, ?> nested) {
            @SuppressWarnings("unchecked")
            Map<String, Object> nestedCopy = new LinkedHashMap<>((Map<String, Object>) nested);
            if (removeJwtCredential(nestedCopy, credential)) {
                removed = true;
                if (nestedCopy.isEmpty()) {
                    additionalInformation.remove("client_jwt_config");
                } else {
                    additionalInformation.put("client_jwt_config", nestedCopy);
                }
            }
        }
        return removed ? JsonUtils.writeValueAsString(additionalInformation) : null;
    }

    /**
     * Removes the credential from the jwt_creds value of the map, matched as for client_jwt_config. The remaining
     * credentials keep the form of the value, a list or a JSON string.
     *
     * @return true if the value contained the credential
     */
    private static boolean removeJwtCredential(Map<String, Object> map, ClientJwtCredential credential) {
        Object value = map.get(ClientJwtConfiguration.JWT_CREDS);
        ClientJwtConfiguration stored;
        try {
            stored = ClientJwtConfiguration.fromJwtCredsValue(value);
        } catch (InvalidClientDetailsException _) {
            // not read for client authentication either
            return false;
        }
        if (stored == null || stored.getClientJwtCredentials() == null) {
            return false;
        }
        int before = stored.getClientJwtCredentials().size();
        ClientJwtConfiguration remaining = ClientJwtConfiguration.delete(stored, new ClientJwtConfiguration(List.of(credential)));
        if (remaining == null || remaining.getClientJwtCredentials() == null) {
            map.remove(ClientJwtConfiguration.JWT_CREDS);
            return true;
        }
        if (remaining.getClientJwtCredentials().size() == before) {
            return false;
        }
        List<ClientJwtCredential> credentials = remaining.getClientJwtCredentials();
        map.put(ClientJwtConfiguration.JWT_CREDS, value instanceof String ? JsonUtils.writeValueAsString(credentials) : JsonUtils.convertValue(credentials, List.class));
        return true;
    }

    /**
     * Row mapper for ClientDetails.
     *
     * @author Dave Syer
     */
    private static class ClientDetailsRowMapper implements RowMapper<ClientDetails> {
        public ClientDetails mapRow(ResultSet rs, int rowNum) throws SQLException {
            UaaClientDetails details = new UaaClientDetails(
                    rs.getString(1),
                    rs.getString(4),
                    rs.getString(5),
                    rs.getString(6),
                    rs.getString(8),
                    rs.getString(7)
            );
            details.setClientSecret(rs.getString(2));
            details.setClientJwtConfig(rs.getString(3));
            if (rs.getObject(9) != null) {
                details.setAccessTokenValiditySeconds(rs.getInt(9));
            }
            if (rs.getObject(10) != null) {
                details.setRefreshTokenValiditySeconds(rs.getInt(10));
            }
            readClientMetadata(details, rs.getString(11), rs.getString(12));

            // lastModified
            if (rs.getObject(13) != null) {
                details.addAdditionalInformation("lastModified", rs.getTimestamp(13));
            }

            //required_user_groups
            String requiredUserGroups = rs.getString(14);
            if (!StringUtils.hasLength(requiredUserGroups)) {
                details.addAdditionalInformation(REQUIRED_USER_GROUPS, emptySet());
            } else {
                details.addAdditionalInformation(REQUIRED_USER_GROUPS, commaDelimitedListToSet(requiredUserGroups));
            }

            return details;
        }
    }

    @Override
    public int getTotalCount() {
        Integer count = jdbcTemplate.queryForObject("select count(*) from oauth_client_details", Integer.class);
        if (count != null) {
            return count;
        }
        return 0;
    }

    protected String getUserId() {
        String userId = null;
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

        //Bootstrap will not have authenticated session
        if (authentication == null) {
            return null;
        }
        if (authentication.getPrincipal() instanceof UaaPrincipal) {
            userId = ((UaaPrincipal) authentication.getPrincipal()).getId();
        } else if (authentication.getPrincipal() instanceof String) {
            ContextSensitiveOAuth2SecurityExpressionMethods contextSensitiveOAuth2SecurityExpressionMethods = new ContextSensitiveOAuth2SecurityExpressionMethods(authentication);
            userId = getCreatedByForClientAndZone((String) authentication.getPrincipal(), contextSensitiveOAuth2SecurityExpressionMethods.getAuthenticationZoneId());
        }
        return userId;
    }

    String getCreatedByForClientAndZone(String clientId, String zoneId) {
        return jdbcTemplate.queryForObject(GET_CREATED_BY_SQL, String.class, new Object[]{clientId, zoneId});
    }
}
