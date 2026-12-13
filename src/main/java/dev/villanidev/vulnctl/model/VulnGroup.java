package dev.villanidev.vulnctl.model;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import dev.villanidev.vulnctl.util.Fingerprint;

public record VulnGroup(
        String cve,
        int maxSeverityRank,
        List<FindingRow> findings) {

    public String label() {
        return "vulnfp-" + Fingerprint.shortHash(cve);
    }

    public String maxSeverity() {
        return findings.stream()
                .map(FindingRow::severity)
                .filter(java.util.Objects::nonNull)
                .max(Comparator.comparingInt(FindingRow::severityRank))
                .orElse("UNKNOWN");
    }

    public String primaryOwnerEmail() {
        return findings.stream()
                .sorted(Comparator.comparingInt(FindingRow::severityRank).reversed())
                .map(FindingRow::ownerEmail)
                .filter(e -> e != null && !e.isBlank())
                .findFirst()
                .orElse(null);
    }

    public List<String> fingerprints() {
        return findings.stream().map(FindingRow::fingerprint).toList();
    }

    public boolean anyFindingMissingOwner() {
        return findings.stream().anyMatch(f ->
                f.ownerEmail() == null || f.ownerEmail().isBlank());
    }

    public static List<VulnGroup> group(List<FindingRow> rows) {
        Map<String, List<FindingRow>> byCve = rows.stream()
                .filter(r -> r.cve() != null && !r.cve().isBlank())
                .collect(Collectors.groupingBy(FindingRow::cve, LinkedHashMap::new, Collectors.toList()));
        return byCve.entrySet().stream()
                .map(e -> {
                    int maxRank = e.getValue().stream()
                            .mapToInt(FindingRow::severityRank)
                            .max()
                            .orElse(FindingRow.RANK_UNKNOWN);
                    return new VulnGroup(e.getKey(), maxRank, e.getValue());
                })
                .toList();
    }
}
