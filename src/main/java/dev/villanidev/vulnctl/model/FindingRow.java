package dev.villanidev.vulnctl.model;

import java.util.List;

public record FindingRow(
        String fingerprint,
        String image,
        String cve,
        String packageName,
        String packageVersion,
        String severity,
        String fixVersion,
        String ticketKey,
        String ownerEmail,
        String ownerAccountId,
        String ownerStatus,
        String status) {

    public static final int RANK_UNKNOWN = 0;
    public static final int RANK_LOW = 1;
    public static final int RANK_MEDIUM = 2;
    public static final int RANK_HIGH = 3;
    public static final int RANK_CRITICAL = 4;

    public static int severityRank(String severity) {
        if (severity == null) {
            return RANK_UNKNOWN;
        }
        return switch (severity.trim().toUpperCase()) {
            case "CRITICAL" -> RANK_CRITICAL;
            case "HIGH" -> RANK_HIGH;
            case "MEDIUM" -> RANK_MEDIUM;
            case "LOW" -> RANK_LOW;
            default -> RANK_UNKNOWN;
        };
    }
}
