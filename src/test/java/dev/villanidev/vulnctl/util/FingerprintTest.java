package dev.villanidev.vulnctl.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import org.junit.jupiter.api.Test;

class FingerprintTest {

    @Test
    void sameInputProducesSameFingerprint() {
        String a = Fingerprint.finding("reg/p/api:1.2", "CVE-2026-1234", "openssl", "3.0.1", "High");
        String b = Fingerprint.finding("reg/p/api:1.2", "CVE-2026-1234", "openssl", "3.0.1", "High");
        assertEquals(a, b);
    }

    @Test
    void differentSeverityProducesDifferentFingerprint() {
        String high = Fingerprint.finding("reg/p/api:1.2", "CVE-2026-1234", "openssl", "3.0.1", "High");
        String critical = Fingerprint.finding("reg/p/api:1.2", "CVE-2026-1234", "openssl", "3.0.1", "Critical");
        assertNotEquals(high, critical);
    }

    @Test
    void differentImageProducesDifferentFingerprint() {
        String a = Fingerprint.finding("reg/p/api:1.2", "CVE-2026-1234", "openssl", "3.0.1", "High");
        String b = Fingerprint.finding("reg/p/other:1.2", "CVE-2026-1234", "openssl", "3.0.1", "High");
        assertNotEquals(a, b);
    }

    @Test
    void shortHashHasSixteenHexChars() {
        assertEquals(16, Fingerprint.shortHash("CVE-2026-1234").length());
    }
}
