package dev.villanidev.vulnctl.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public final class Fingerprint {

    private Fingerprint() {
    }

    public static String of(String... parts) {
        String input = String.join("|", parts);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String finding(String image, String cve, String packageName,
                                 String packageVersion, String severity) {
        return of(image, cve, packageName, packageVersion, severity);
    }

    public static String shortHash(String input) {
        return of(input).substring(0, 16);
    }
}
