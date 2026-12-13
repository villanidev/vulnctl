package dev.villanidev.vulnctl.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class VulnGroupTest {

    private FindingRow row(String cve, String image, String severity, String ownerEmail) {
        return new FindingRow("fp-" + image + "-" + cve, image, cve, "openssl", "3.0.1",
                severity, "3.0.5", null, ownerEmail, null,
                ownerEmail != null ? "RESOLVED" : "PENDING", "NEW");
    }

    @Test
    void groupsFindingsByCve() {
        List<FindingRow> rows = List.of(
                row("CVE-2026-1", "img-a", "High", "a@acme.com"),
                row("CVE-2026-1", "img-b", "Critical", "b@acme.com"),
                row("CVE-2026-2", "img-a", "High", "a@acme.com"));
        List<VulnGroup> groups = VulnGroup.group(rows);
        assertEquals(2, groups.size());
        assertEquals(2, groups.get(0).findings().size());
    }

    @Test
    void maxSeverityIsTheHighestInTheGroup() {
        VulnGroup group = VulnGroup.group(List.of(
                row("CVE-2026-1", "img-a", "High", "a@acme.com"),
                row("CVE-2026-1", "img-b", "Critical", null))).get(0);
        assertEquals("CRITICAL", group.maxSeverity().toUpperCase());
    }

    @Test
    void labelIsStableAndPrefixed() {
        VulnGroup group = VulnGroup.group(List.of(
                row("CVE-2026-1", "img-a", "High", "a@acme.com"))).get(0);
        assertTrue(group.label().startsWith("vulnfp-"));
        assertEquals(group.label(), VulnGroup.group(List.of(
                row("CVE-2026-1", "img-z", "Low", null))).get(0).label());
    }

    @Test
    void primaryOwnerPicksHighestSeverityOwner() {
        VulnGroup group = VulnGroup.group(List.of(
                row("CVE-2026-1", "img-a", "High", "high-owner@acme.com"),
                row("CVE-2026-1", "img-b", "Critical", "critical-owner@acme.com"))).get(0);
        assertEquals("critical-owner@acme.com", group.primaryOwnerEmail());
    }

    @Test
    void anyFindingMissingOwnerIsDetected() {
        VulnGroup group = VulnGroup.group(List.of(
                row("CVE-2026-1", "img-a", "High", "a@acme.com"),
                row("CVE-2026-1", "img-b", "High", null))).get(0);
        assertTrue(group.anyFindingMissingOwner());
    }
}
