package org.cloudfoundry.identity.uaa.login;

import org.apache.commons.lang3.RandomStringUtils;
import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.account.EmailAccountCreationService;
import org.cloudfoundry.identity.uaa.authentication.UaaPrincipal;
import org.cloudfoundry.identity.uaa.codestore.JdbcExpiringCodeStore;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.login.test.MockMvcTestClient;
import org.cloudfoundry.identity.uaa.message.EmailService;
import org.cloudfoundry.identity.uaa.message.util.FakeJavaMailSender;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils.PredictableGenerator;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.jdbc.JdbcScimUserProvisioning;
import org.cloudfoundry.identity.uaa.test.TestClient;
import org.cloudfoundry.identity.uaa.test.UaaTestAccounts;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.SessionUtils;
import org.cloudfoundry.identity.uaa.util.SetServerNameRequestPostProcessor;
import org.cloudfoundry.identity.uaa.zone.BrandingInformation;
import org.cloudfoundry.identity.uaa.zone.Consent;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.MultitenancyFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mock.env.MockPropertySource;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.support.StandardServletEnvironment;

import java.util.Collections;

import static org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils.CookieCsrfPostProcessor.cookieCsrf;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItemInArray;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.securityContext;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.xpath;
import static org.springframework.util.StringUtils.hasText;
import static org.springframework.util.StringUtils.isEmpty;

@DefaultTestContext
class AccountsControllerMockMvcTests {

    private final String LOGIN_REDIRECT = "/login?success=verify_success";
    private final String USER_PASSWORD = "secr3T";
    private String userEmail;
    private MockMvcTestClient mockMvcTestClient;
    private AlphanumericRandomValueStringGenerator generator = new AlphanumericRandomValueStringGenerator();

    @Autowired
    private WebApplicationContext webApplicationContext;
    @Autowired
    private MockMvc mockMvc;
    private TestClient testClient;
    @Autowired
    private FakeJavaMailSender fakeJavaMailSender;
    private JavaMailSender originalEmailSender;

    @BeforeEach
    void setUp() {
        testClient = new TestClient(mockMvc);

        EmailService emailService = webApplicationContext.getBean("emailService", EmailService.class);
        originalEmailSender = emailService.getMailSender();
        emailService.setMailSender(fakeJavaMailSender);

        userEmail = "user" + new AlphanumericRandomValueStringGenerator().generate() + "@example.com";
        assertNotNull(webApplicationContext.getBean("messageService"));
        IdentityZoneHolder.setProvisioning(webApplicationContext.getBean(IdentityZoneProvisioning.class));

        mockMvcTestClient = new MockMvcTestClient(mockMvc);
    }

    private void setProperty(String name, String value) {
        StandardServletEnvironment env = (StandardServletEnvironment) webApplicationContext.getEnvironment();
        MockPropertySource mockPropertySource = new MockPropertySource();
        mockPropertySource.setProperty(name, value);
        env.getPropertySources().addLast(mockPropertySource);
        assertEquals(value, webApplicationContext.getEnvironment().getProperty(name));
    }

    @AfterEach
    void clearEmails() {
        webApplicationContext.getBean("emailService", EmailService.class).setMailSender(originalEmailSender);
        fakeJavaMailSender.clearMessage();
    }

    @Test
    void testCreateActivationEmailPage() throws Exception {
        mockMvc.perform(get("/create_account"))
                .andExpect(content().string(containsString("Create your account")));
    }

    @Test
    void testCreateActivationEmailPageWithinZone() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(get("/create_account")
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(content().string(containsString("Create your account")));
    }

    @Test
    void testActivationEmailSentPage() throws Exception {
        mockMvc.perform(get("/accounts/email_sent"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Create your account")))
                .andExpect(xpath("//input[@disabled='disabled']/@value").string("Email successfully sent"));
    }

    @Test
    void testActivationEmailSentPageWithinZone() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(get("/accounts/email_sent")
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Create your account")))
                .andExpect(xpath("//input[@disabled='disabled']/@value").string("Email successfully sent"))
                .andExpect(content().string(containsString("Cloud Foundry")));
    }

    @Test
    void testPageTitle() throws Exception {
        mockMvc.perform(get("/create_account"))
                .andExpect(content().string(containsString("<title>Cloud Foundry</title>")));
    }

    @Test
    void testPageTitleWithinZone() throws Exception {
        String subdomain = generator.generate();
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(get("/create_account")
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(content().string(containsString("<title>" + zone.getName() + "</title>")));
    }

    @Test
    void testCreateAccountWithDisableSelfService() throws Exception {
        String subdomain = generator.generate();
        IdentityZone zone = MultitenancyFixture.identityZone(subdomain, subdomain);
        zone.getConfig().getLinks().getSelfService().setSelfServiceLinksEnabled(false);

        MockMvcUtils.createOtherIdentityZoneAndReturnResult(mockMvc, webApplicationContext, getUaaBaseClientDetails(), zone, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(get("/create_account")
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(model().attribute("error_message_code", "self_service_disabled"))
                .andExpect(view().name("error"))
                .andExpect(status().isNotFound());
    }

    @Test
    void testDisableSelfServiceCreateAccountPost() throws Exception {
        String subdomain = generator.generate();
        IdentityZone zone = MultitenancyFixture.identityZone(subdomain, subdomain);
        zone.getConfig().getLinks().getSelfService().setSelfServiceLinksEnabled(false);

        MockMvcUtils.createOtherIdentityZoneAndReturnResult(mockMvc, webApplicationContext, getUaaBaseClientDetails(), zone, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost"))
                .param("email", userEmail)
                .param("password", "secr3T")
                .param("password_confirmation", "secr3T"))
                .andExpect(model().attribute("error_message_code", "self_service_disabled"))
                .andExpect(view().name("error"))
                .andExpect(status().isNotFound());
    }

    @Test
    void defaultZoneLogoNull_useAssetBaseUrlImage() throws Exception {
        mockMvc.perform(get("/create_account"))
                .andExpect(content().string(containsString("background-image: url(/resources/oss/images/product-logo.png);")));
    }

    @Test
    void zoneLogoNull_doNotDisplayImage() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(get("/create_account")
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(content().string(not(containsString("background-image: url(/resources/oss/images/product-logo.png);"))));
    }

    @Test
    void registrationShowsTheSameConfirmationForAvailableAndOccupiedAddresses() throws Exception {
        createVerifiedAccount(userEmail);
        String availableEmail = generator.generate() + "@example.com";

        for (String email : new String[] {availableEmail, userEmail}) {
            mockMvc.perform(post("/create_account.do")
                            .with(cookieCsrf())
                            .param("email", email)
                            .param("password", USER_PASSWORD)
                            .param("password_confirmation", USER_PASSWORD))
                    .andExpect(status().isFound())
                    .andExpect(redirectedUrl("accounts/email_sent"));
        }
    }

    @Test
    void emailChangeShowsTheSameConfirmationForAvailableAndOccupiedAddresses() throws Exception {
        createVerifiedAccount(userEmail);
        String occupiedEmail = generator.generate() + "@example.com";
        createVerifiedAccount(occupiedEmail);
        String availableEmail = generator.generate() + "@example.com";
        SecurityContext securityContext = MockMvcUtils.getUaaSecurityContext(
                userEmail, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        for (String email : new String[] {availableEmail, occupiedEmail}) {
            mockMvc.perform(post("/change_email.do")
                            .with(securityContext(securityContext))
                            .with(cookieCsrf())
                            .param("newEmail", email)
                            .param("client_id", ""))
                    .andExpect(status().isFound())
                    .andExpect(redirectedUrl("email_sent?code=email_change"));
        }
    }

    private void createVerifiedAccount(String email) {
        ScimUser user = new ScimUser(null, email, "Test", "User");
        user.setPrimaryEmail(email);
        user.setVerified(true);
        webApplicationContext.getBean(JdbcScimUserProvisioning.class)
                .createUser(user, USER_PASSWORD, IdentityZoneHolder.getCurrentZoneId());
    }

    @Test
    void testCreatingAnAccount() throws Exception {
        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .param("email", userEmail)
                .param("password", "secr3T")
                .param("password_confirmation", "secr3T"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("accounts/email_sent"));

        JdbcScimUserProvisioning scimUserProvisioning = webApplicationContext.getBean(JdbcScimUserProvisioning.class);
        ScimUser scimUser = scimUserProvisioning.query("userName eq '" + userEmail + "' and origin eq '" + OriginKeys.UAA + "'", IdentityZoneHolder.get().getId()).get(0);
        assertFalse(scimUser.isVerified());

        mockMvc.perform(get("/verify_user")
                .param("code", "test" + generator.counter.get()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl(LOGIN_REDIRECT))
                .andReturn();

        MvcResult mvcResult = loginWithAccount("")
                .andExpect(authenticated())
                .andReturn();

        SecurityContext securityContext = (SecurityContext) mvcResult.getRequest().getSession().getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        Authentication authentication = securityContext.getAuthentication();
        assertThat(authentication.getPrincipal(), instanceOf(UaaPrincipal.class));
        UaaPrincipal principal = (UaaPrincipal) authentication.getPrincipal();
        assertThat(principal.getEmail(), equalTo(userEmail));
        assertThat(principal.getOrigin(), equalTo(OriginKeys.UAA));
    }

    @Test
    void testCreatingAnAccountWithAnEmptyClientId() throws Exception {
        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .param("email", userEmail)
                .param("password", "secr3T")
                .param("password_confirmation", "secr3T")
                .param("client_id", ""))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("accounts/email_sent"));

        mockMvc.perform(get("/verify_user")
                .param("code", "test" + generator.counter.get()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl(LOGIN_REDIRECT))
                .andReturn();

        MvcResult mvcResult = loginWithAccount("")
                .andExpect(authenticated())
                .andReturn();

        SecurityContext securityContext = (SecurityContext) mvcResult.getRequest().getSession().getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        Authentication authentication = securityContext.getAuthentication();
        assertThat(authentication.getPrincipal(), instanceOf(UaaPrincipal.class));
        UaaPrincipal principal = (UaaPrincipal) authentication.getPrincipal();
        assertThat(principal.getEmail(), equalTo(userEmail));
        assertThat(principal.getOrigin(), equalTo(OriginKeys.UAA));
    }

    @Test
    void testCreatingAnAccountWithClientRedirect() throws Exception {
        createAccount("http://redirect.uri/client", "http://redirect.uri/client");
    }

    @Test
    void testCreatingAnAccountWithFallbackClientRedirect() throws Exception {
        createAccount("http://redirect.uri/fallback", null);
    }

    @Test
    void testCreatingAnAccountWithNoClientRedirect() throws Exception {
        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .param("email", userEmail)
                .param("password", "secr3T")
                .param("password_confirmation", "secr3T"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("accounts/email_sent"));

        FakeJavaMailSender.MimeMessageWrapper message = fakeJavaMailSender.getSentMessages().get(0);
        assertTrue(message.getContentString().contains("Cloud Foundry"));
        assertThat(message.getMessage().getHeader("From"), hasItemInArray("Cloud Foundry <admin@localhost>"));

        mockMvc.perform(get("/verify_user")
                .param("code", "test" + generator.counter.get()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl(LOGIN_REDIRECT))
                .andReturn();

        MvcResult mvcResult = loginWithAccount("")
                .andExpect(authenticated())
                .andReturn();

        SecurityContext securityContext = (SecurityContext) mvcResult.getRequest().getSession().getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        Authentication authentication = securityContext.getAuthentication();
        assertThat(authentication.getPrincipal(), instanceOf(UaaPrincipal.class));
        UaaPrincipal principal = (UaaPrincipal) authentication.getPrincipal();
        assertThat(principal.getEmail(), equalTo(userEmail));
        assertThat(principal.getOrigin(), equalTo(OriginKeys.UAA));
    }

    @Test
    void testCreatingAnAccountInAnotherZoneWithNoClientRedirect() throws Exception {
        String subdomain = "mysubdomain2";
        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        IdentityZone identityZone = new IdentityZone();
        identityZone.setSubdomain(subdomain);
        identityZone.setName(subdomain + "zone");
        identityZone.setId(new AlphanumericRandomValueStringGenerator().generate());

        String zonesCreateToken = mockMvcTestClient.getOAuthAccessToken("identity", "identitysecret", "client_credentials", "zones.write");
        mockMvc.perform(post("/identity-zones")
                .header("Authorization", "Bearer " + zonesCreateToken)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(identityZone)))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost"))
                .param("email", userEmail)
                .param("password", USER_PASSWORD)
                .param("password_confirmation", USER_PASSWORD))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("accounts/email_sent"));

        FakeJavaMailSender.MimeMessageWrapper message = fakeJavaMailSender.getSentMessages().get(0);
        String link = mockMvcTestClient.extractLink(message.getContentString());
        assertTrue(message.getContentString().contains(subdomain + "zone"));
        assertThat(message.getMessage().getHeader("From"), hasItemInArray(subdomain + "zone <admin@localhost>"));
        assertFalse(message.getContentString().contains("Cloud Foundry"));
        assertFalse(message.getContentString().contains("Pivotal"));
        assertFalse(isEmpty(link));
        assertTrue(link.contains(subdomain + ".localhost"));

        mockMvc.perform(get("/verify_user")
                .param("code", "test" + generator.counter.get())
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl(LOGIN_REDIRECT))
                .andReturn();

        MvcResult mvcResult = loginWithAccount(subdomain)
                .andExpect(redirectedUrl("/"))
                .andExpect(authenticated())
                .andReturn();

        SecurityContext securityContext = (SecurityContext) mvcResult.getRequest().getSession().getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        Authentication authentication = securityContext.getAuthentication();
        assertThat(authentication.getPrincipal(), instanceOf(UaaPrincipal.class));
        UaaPrincipal principal = (UaaPrincipal) authentication.getPrincipal();
        assertThat(principal.getEmail(), equalTo(userEmail));
        assertThat(principal.getOrigin(), equalTo(OriginKeys.UAA));
    }

    @Test
    void testCreatingAnAccountInAnotherZoneWithClientRedirect() throws Exception {
        String subdomain = "mysubdomain1";
        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        IdentityZone identityZone = new IdentityZone();
        identityZone.setSubdomain(subdomain);
        identityZone.setName(subdomain);
        identityZone.setId(new AlphanumericRandomValueStringGenerator().generate());

        MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, getUaaBaseClientDetails(), IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(post("/create_account.do")
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost"))
                .with(cookieCsrf())
                .param("email", userEmail)
                .param("password", "secr3T")
                .param("password_confirmation", "secr3T")
                .param("client_id", "myzoneclient")
                .param("redirect_uri", "http://myzoneclient.example.com"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("accounts/email_sent"));

        FakeJavaMailSender.MimeMessageWrapper message = fakeJavaMailSender.getSentMessages().get(0);
        String link = mockMvcTestClient.extractLink(message.getContentString());
        assertFalse(isEmpty(link));
        assertTrue(link.contains(subdomain + ".localhost"));

        mockMvc.perform(get("/verify_user")
                .param("code", "test" + generator.counter.get())
                .with(new SetServerNameRequestPostProcessor(subdomain + ".localhost")))
                .andExpect(redirectedUrl(LOGIN_REDIRECT + "&form_redirect_uri=http://myzoneclient.example.com"))
                .andReturn();

        MvcResult mvcResult = loginWithAccount(subdomain)
                .andExpect(authenticated())
                .andReturn();

        SecurityContext securityContext = (SecurityContext) mvcResult.getRequest().getSession().getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        Authentication authentication = securityContext.getAuthentication();
        assertThat(authentication.getPrincipal(), instanceOf(UaaPrincipal.class));
        UaaPrincipal principal = (UaaPrincipal) authentication.getPrincipal();
        assertThat(principal.getEmail(), equalTo(userEmail));
        assertThat(principal.getOrigin(), equalTo(OriginKeys.UAA));
    }

    private UaaClientDetails getUaaBaseClientDetails() {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("myzoneclient");
        clientDetails.setClientSecret("myzoneclientsecret");
        clientDetails.setAuthorizedGrantTypes(Collections.singletonList("client_credentials"));
        clientDetails.setRegisteredRedirectUri(Collections.singleton("http://myzoneclient.example.com"));
        return clientDetails;
    }

    @Test
    void redirectToSavedRequest_ifPresent() throws Exception {
        MockHttpSession session = MockMvcUtils.getSavedRequestSession();

        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .session(session)
                .param("email", "testuser@test.org")
                .param("password", "test-password")
                .param("password_confirmation", "test-password"))
                .andExpect(redirectedUrl("accounts/email_sent"));

        mockMvc.perform(get("/verify_user")
                .session(session)
                .param("code", "test" + generator.counter.get()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl(LOGIN_REDIRECT))
                .andReturn();

        assertNotNull(SessionUtils.getSavedRequestSession(session).getRedirectUrl());
    }

    @Test
    void ifInvalidOrExpiredCode_goTo_createAccountDefaultPage() throws Exception {
        mockMvc.perform(get("/verify_user")
                .param("code", "expired-code"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(model().attribute("error_message_code", "code_expired"))
                .andExpect(view().name("accounts/link_prompt"))
                .andExpect(xpath("//a[text()='here']/@href").string("/create_account"));
    }

    @Test
    void ifInvalidOrExpiredCode_withNonDefaultSignupLinkProperty_goToNonDefaultSignupPage() throws Exception {
        String signUpLink = "http://mypage.com/signup";

        setProperty("links.signup", signUpLink);

        mockMvc.perform(get("/verify_user")
                .param("code", "expired-code"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(model().attribute("error_message_code", "code_expired"))
                .andExpect(view().name("accounts/link_prompt"))
                .andExpect(xpath("//a[text()='here']/@href").string(signUpLink));
    }

    @Test
    void testConsentIfConfigured_displaysConsentTextAndLink() throws Exception {
        String randomZoneSubdomain = generator.generate();
        String consentText = "Terms and Conditions";
        String consentLink = "http://google.com";
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(
                randomZoneSubdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        zone.getConfig().setBranding(new BrandingInformation());
        zone.getConfig().getBranding().setConsent(new Consent());
        zone.getConfig().getBranding().getConsent().setText(consentText);
        zone.getConfig().getBranding().getConsent().setLink(consentLink);
        MockMvcUtils.updateZone(mockMvc, zone);

        mockMvc.perform(get("/create_account")
                .with(new SetServerNameRequestPostProcessor(randomZoneSubdomain + ".localhost")))
                .andExpect(content().string(containsString(consentText)))
                .andExpect(content().string(containsString(consentLink)));
    }

    @Test
    void testConsentIfConfigured_displayConsentTextWhenNoLinkConfigured() throws Exception {
        String randomZoneSubdomain = generator.generate();
        String consentText = "Terms and Conditions";
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(
                randomZoneSubdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        zone.getConfig().setBranding(new BrandingInformation());
        zone.getConfig().getBranding().setConsent(new Consent());
        zone.getConfig().getBranding().getConsent().setText(consentText);
        MockMvcUtils.updateZone(mockMvc, zone);

        mockMvc.perform(get("/create_account")
                .with(new SetServerNameRequestPostProcessor(randomZoneSubdomain + ".localhost")))
                .andExpect(content().string(containsString(consentText)));
    }

    @Test
    void testConsentIfConfigured_displaysMeaningfulErrorWhenConsentNotProvided() throws Exception {
        String randomZoneSubdomain = generator.generate();
        String consentText = "Terms and Conditions";
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(
                randomZoneSubdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        zone.getConfig().setBranding(new BrandingInformation());
        zone.getConfig().getBranding().setConsent(new Consent());
        zone.getConfig().getBranding().getConsent().setText(consentText);
        MockMvcUtils.updateZone(mockMvc, zone);

        mockMvc.perform(post("/create_account.do")
                .with(new SetServerNameRequestPostProcessor(randomZoneSubdomain + ".localhost"))
                .with(cookieCsrf())
                .param("email", userEmail)
                .param("password", USER_PASSWORD)
                .param("password_confirmation", USER_PASSWORD)
                .param("does_user_consent", "false"))
                .andExpect(content().string(containsString("Please agree before continuing.")));
    }

    private UaaClientDetails createTestClient() throws Exception {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("test-client-" + RandomStringUtils.randomAlphanumeric(200));
        clientDetails.setClientSecret("test-client-secret");
        clientDetails.setAuthorizedGrantTypes(Collections.singletonList("client_credentials"));
        clientDetails.setRegisteredRedirectUri(Collections.singleton("http://redirect.uri/*"));
        clientDetails.addAdditionalInformation(EmailAccountCreationService.SIGNUP_REDIRECT_URL, "http://redirect.uri/fallback");

        UaaTestAccounts testAccounts = UaaTestAccounts.standard(null);
        String adminToken = testClient.getClientCredentialsOAuthAccessToken(testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(), "clients.admin");
        return MockMvcUtils.createClient(mockMvc, adminToken, clientDetails);
    }

    private void createAccount(String expectedRedirectUri, String redirectUri) throws Exception {
        PredictableGenerator generator = new PredictableGenerator();
        JdbcExpiringCodeStore store = webApplicationContext.getBean(JdbcExpiringCodeStore.class);
        store.setGenerator(generator);

        UaaClientDetails clientDetails = createTestClient();


        mockMvc.perform(post("/create_account.do")
                .with(cookieCsrf())
                .param("email", userEmail)
                .param("password", USER_PASSWORD)
                .param("password_confirmation", USER_PASSWORD)
                .param("client_id", clientDetails.getClientId())
                .param("redirect_uri", redirectUri))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("accounts/email_sent"));

        FakeJavaMailSender.MimeMessageWrapper message = fakeJavaMailSender.getSentMessages().get(0);
        assertTrue(message.getContentString().contains("Cloud Foundry"));
        assertThat(message.getMessage().getHeader("From"), hasItemInArray("Cloud Foundry <admin@localhost>"));

        mockMvc.perform(get("/verify_user")
                .param("code", "test" + generator.counter.get()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl(LOGIN_REDIRECT + "&form_redirect_uri=" + expectedRedirectUri))
                .andReturn();

        MvcResult mvcResult = loginWithAccount("")
                .andExpect(authenticated())
                .andReturn();

        SecurityContext securityContext = (SecurityContext) mvcResult.getRequest().getSession().getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        Authentication authentication = securityContext.getAuthentication();
        assertThat(authentication.getPrincipal(), instanceOf(UaaPrincipal.class));
        UaaPrincipal principal = (UaaPrincipal) authentication.getPrincipal();
        assertThat(principal.getEmail(), equalTo(userEmail));
        assertThat(principal.getOrigin(), equalTo(OriginKeys.UAA));
    }

    private ResultActions loginWithAccount(String subdomain) throws Exception {

        MockHttpServletRequestBuilder req = post("/login.do")
                .param("username", userEmail)
                .param("password", USER_PASSWORD)
                .with(cookieCsrf());

        if (hasText(subdomain)) {
            req.with(new SetServerNameRequestPostProcessor(subdomain + ".localhost"));
        }

        return mockMvc.perform(req)
                .andExpect(status().isFound());
    }
}
