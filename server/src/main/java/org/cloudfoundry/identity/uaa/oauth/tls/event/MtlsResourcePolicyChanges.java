package org.cloudfoundry.identity.uaa.oauth.tls.event;

import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The difference between two states of a zone's named mTLS allowed-resource policies, expressed in
 * the terms that matter for authorization: which policies appeared, which disappeared, and for each
 * policy present in both, which resources were added and removed.
 *
 * <p>Resources are compared as sets. Order and duplicates within a policy's list have no effect on
 * what a client may request ({@code allowedResources.contains(resource)}), so a reordering is not a
 * change. Policy names are kept in sorted order so an audit record for a given change is always
 * byte-identical.
 */
public record MtlsResourcePolicyChanges(
        Map<String, List<String>> added,
        Map<String, List<String>> removed,
        Map<String, ResourceDelta> modified) {

    /** Resources added to and removed from one policy that exists before and after the change. */
    public record ResourceDelta(List<String> added, List<String> removed) {
    }

    public MtlsResourcePolicyChanges {
        added = Collections.unmodifiableMap(new TreeMap<>(added));
        removed = Collections.unmodifiableMap(new TreeMap<>(removed));
        modified = Collections.unmodifiableMap(new TreeMap<>(modified));
    }

    /**
     * A detached copy of {@code policies} reduced to name -> resources. A {@code null} map, policy or
     * resource list is treated as empty, so a snapshot can always be compared.
     */
    public static Map<String, List<String>> snapshot(Map<String, MtlsResourcePolicy> policies) {
        Map<String, List<String>> snapshot = new TreeMap<>();
        if (policies == null) {
            return snapshot;
        }
        policies.forEach((name, policy) -> {
            if (name != null) {
                List<String> resources = policy == null || policy.getAllowedResources() == null
                        ? List.of()
                        : List.copyOf(policy.getAllowedResources().stream()
                                .filter(java.util.Objects::nonNull).toList());
                snapshot.put(name, resources);
            }
        });
        return snapshot;
    }

    public static MtlsResourcePolicyChanges between(
            Map<String, List<String>> before, Map<String, List<String>> after) {
        Map<String, List<String>> previous = before == null ? Map.of() : before;
        Map<String, List<String>> current = after == null ? Map.of() : after;

        Map<String, List<String>> added = new TreeMap<>();
        Map<String, List<String>> removed = new TreeMap<>();
        Map<String, ResourceDelta> modified = new TreeMap<>();

        current.forEach((name, resources) -> {
            if (!previous.containsKey(name)) {
                added.put(name, distinct(resources));
            }
        });
        previous.forEach((name, resources) -> {
            if (!current.containsKey(name)) {
                removed.put(name, distinct(resources));
            }
        });
        current.forEach((name, resources) -> {
            if (previous.containsKey(name)) {
                List<String> addedResources = minus(resources, previous.get(name));
                List<String> removedResources = minus(previous.get(name), resources);
                if (!addedResources.isEmpty() || !removedResources.isEmpty()) {
                    modified.put(name, new ResourceDelta(addedResources, removedResources));
                }
            }
        });
        return new MtlsResourcePolicyChanges(added, removed, modified);
    }

    public boolean isEmpty() {
        return added.isEmpty() && removed.isEmpty() && modified.isEmpty();
    }

    private static List<String> distinct(List<String> values) {
        return values == null ? List.of() : List.copyOf(new LinkedHashSet<>(values));
    }

    /** Elements of {@code from} not in {@code without}, in {@code from}'s order, without duplicates. */
    private static List<String> minus(List<String> from, List<String> without) {
        if (from == null) {
            return List.of();
        }
        Set<String> exclude = without == null ? Set.of() : Set.copyOf(without);
        List<String> result = new ArrayList<>();
        for (String value : new LinkedHashSet<>(from)) {
            if (!exclude.contains(value)) {
                result.add(value);
            }
        }
        return List.copyOf(result);
    }
}
