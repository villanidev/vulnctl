package dev.villanidev.vulnctl.util;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class ImageAliasTest {

    @Test
    void stripsRegistryHostAndTag() {
        assertEquals("pagamentos/api",
                ImageAlias.resolve("registry.acme.com/pagamentos/api:1.2", "path"));
    }

    @Test
    void stripsRegistryHostAndDigest() {
        assertEquals("pagamentos/api",
                ImageAlias.resolve("registry.acme.com/pagamentos/api@sha256:deadbeef", "path"));
    }

    @Test
    void keepsPathWhenHostHasNoDot() {
        assertEquals("team/api",
                ImageAlias.resolve("team/api:latest", "path"));
    }

    @Test
    void nameModeReturnsLastSegment() {
        assertEquals("api",
                ImageAlias.resolve("registry.acme.com/pagamentos/api:1.2", "name"));
    }

    @Test
    void handlesLocalhostRegistry() {
        assertEquals("api",
                ImageAlias.resolve("localhost:5000/api:dev", "path"));
    }

    @Test
    void handlesImageWithoutRegistry() {
        assertEquals("api",
                ImageAlias.resolve("api:1.0", "path"));
    }
}
