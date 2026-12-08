package org.cloudfoundry.identity.uaa.oauth.tls.event;

import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class MtlsResourcePolicyChangesTest {

    private static final String A = "https://a.example.com";
    private static final String B = "https://b.example.com";
    private static final String C = "https://c.example.com";

    @Test
    void identicalPoliciesAreNoChange() {
        Map<String, List<String>> policies = Map.of("p", List.of(A, B));
        assertThat(MtlsResourcePolicyChanges.between(policies, Map.of("p", List.of(A, B))).isEmpty()).isTrue();
    }

    @Test
    void nullAndEmptyAreTheSameNoChange() {
        assertThat(MtlsResourcePolicyChanges.between(null, null).isEmpty()).isTrue();
        assertThat(MtlsResourcePolicyChanges.between(null, Map.of()).isEmpty()).isTrue();
        assertThat(MtlsResourcePolicyChanges.between(Map.of(), null).isEmpty()).isTrue();
    }

    @Test
    void reorderingAndDuplicatesAreNotAChange() {
        // allowedResources.contains(resource) is unaffected by either.
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of("p", List.of(A, B)), Map.of("p", List.of(B, A, B)));
        assertThat(changes.isEmpty()).isTrue();
    }

    @Test
    void newPolicyIsAdded() {
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of(), Map.of("p", List.of(A, B)));
        assertThat(changes.added()).isEqualTo(Map.of("p", List.of(A, B)));
        assertThat(changes.removed()).isEmpty();
        assertThat(changes.modified()).isEmpty();
    }

    @Test
    void missingPolicyIsRemovedWithTheResourcesItGranted() {
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of("p", List.of(A)), Map.of());
        assertThat(changes.removed()).isEqualTo(Map.of("p", List.of(A)));
        assertThat(changes.added()).isEmpty();
        assertThat(changes.modified()).isEmpty();
    }

    @Test
    void changedResourcesAreReportedPerPolicyInListOrder() {
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of("p", List.of(A, B)), Map.of("p", List.of(C, B)));
        assertThat(changes.modified()).containsOnlyKeys("p");
        assertThat(changes.modified().get("p").added()).containsExactly(C);
        assertThat(changes.modified().get("p").removed()).containsExactly(A);
        assertThat(changes.added()).isEmpty();
        assertThat(changes.removed()).isEmpty();
    }

    @Test
    void addedRemovedAndModifiedAreIndependent() {
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of("kept", List.of(A), "changed", List.of(A), "gone", List.of(B)),
                Map.of("kept", List.of(A), "changed", List.of(A, C), "new", List.of(C)));
        assertThat(changes.added()).isEqualTo(Map.of("new", List.of(C)));
        assertThat(changes.removed()).isEqualTo(Map.of("gone", List.of(B)));
        assertThat(changes.modified()).containsOnlyKeys("changed");
        assertThat(changes.modified().get("changed").added()).containsExactly(C);
        assertThat(changes.modified().get("changed").removed()).isEmpty();
    }

    @Test
    void policyNamesAreOrderedSoTheRecordIsDeterministic() {
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of(), Map.of("zeta", List.of(A), "alpha", List.of(A), "mid", List.of(A)));
        assertThat(changes.added().keySet()).containsExactly("alpha", "mid", "zeta");
    }

    @Test
    void snapshotTreatsNullPolicyAndNullListAsEmpty() {
        Map<String, MtlsResourcePolicy> policies = new HashMap<>();
        policies.put("nullPolicy", null);
        MtlsResourcePolicy nullList = new MtlsResourcePolicy();
        nullList.setAllowedResources(null);
        policies.put("nullList", nullList);
        MtlsResourcePolicy withNullEntry = new MtlsResourcePolicy();
        withNullEntry.setAllowedResources(new ArrayList<>(Arrays.asList(A, null)));
        policies.put("nullEntry", withNullEntry);

        Map<String, List<String>> snapshot = MtlsResourcePolicyChanges.snapshot(policies);

        assertThat(snapshot).isEqualTo(Map.of("nullPolicy", List.of(), "nullList", List.of(), "nullEntry", List.of(A)));
        assertThat(MtlsResourcePolicyChanges.snapshot(null)).isEmpty();
    }

    @Test
    void snapshotIsDetachedFromTheLivePolicy() {
        MtlsResourcePolicy policy = new MtlsResourcePolicy();
        policy.setAllowedResources(new ArrayList<>(List.of(A)));
        Map<String, List<String>> snapshot = MtlsResourcePolicyChanges.snapshot(Map.of("p", policy));

        policy.getAllowedResources().add(B);

        assertThat(snapshot.get("p")).containsExactly(A);
    }
}
