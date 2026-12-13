package dev.villanidev.vulnctl.service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Optional;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@ApplicationScoped
public class PackageRegistryService {

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter
            .ofPattern("yyyyMMdd'T'HHmmss'Z'")
            .withZone(ZoneOffset.UTC);

    private final HttpClient http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NORMAL)
            .connectTimeout(Duration.ofSeconds(15))
            .build();

    private final JsonMapper json = JsonMapper.builder().build();

    @ConfigProperty(name = "gitlab.api-url", defaultValue = "https://gitlab.com/api/v4")
    String apiUrl;

    @ConfigProperty(name = "gitlab.project-id")
    Optional<String> projectId;

    @ConfigProperty(name = "gitlab.token")
    Optional<String> token;

    @ConfigProperty(name = "gitlab.db.package-name", defaultValue = "sysdig-findings")
    String packageName;

    @ConfigProperty(name = "gitlab.db.file-name", defaultValue = "findings.db")
    String fileName;

    @ConfigProperty(name = "gitlab.db.version")
    Optional<String> configuredVersion;

    /**
     * Baixa a versão mais recente do DB. Retorna false se o registry ainda não
     * tem pacote (primeira execução) — o arquivo permanece inexistente e o
     * schema é criado pelo DatabaseService no primeiro comando que roda.
     */
    public boolean pull(Path target) {
        validateConfig();
        Optional<String> version = latestVersion();
        if (version.isEmpty()) {
            return false;
        }
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(downloadUrl(version.get())))
                    .header("PRIVATE-TOKEN", token.get())
                    .GET()
                    .build();
            HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                throw new IllegalStateException("Falha ao baixar DB do registry: HTTP "
                        + response.statusCode() + " — " + bodyOf(response));
            }
            Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
            Files.write(tmp, response.body());
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            Log.infof("Registry: DB baixado (versão %s, %d bytes)", version.get(), response.body().length);
            return true;
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Falha de I/O ao baixar DB do registry", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Download do DB interrompido", e);
        }
    }

    public void push(Path file, String versionOverride) {
        validateConfig();
        String version = resolveVersion(versionOverride);
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(downloadUrl(version)))
                    .header("PRIVATE-TOKEN", token.get())
                    .header("Content-Type", "application/octet-stream")
                    .PUT(HttpRequest.BodyPublishers.ofFile(file.toAbsolutePath()))
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IllegalStateException("Falha ao enviar DB ao registry: HTTP "
                        + response.statusCode() + " — " + response.body());
            }
            Log.infof("Registry: DB enviado (versão %s)", version);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Falha de I/O ao enviar DB ao registry", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Upload do DB interrompido", e);
        }
    }

    private Optional<String> latestVersion() {
        String url = apiUrl + "/projects/" + encode(projectId.get())
                + "/packages?package_name=" + encode(packageName) + "&sort=desc&per_page=1";
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .header("PRIVATE-TOKEN", token.get())
                    .GET()
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new IllegalStateException("Falha ao listar pacotes do registry: HTTP "
                        + response.statusCode() + " — " + response.body());
            }
            JsonNode packages = json.readTree(response.body());
            if (!packages.isArray() || packages.size() == 0) {
                return Optional.empty();
            }
            return Optional.ofNullable(packages.get(0).path("version").asText());
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Falha ao consultar pacotes do registry", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Consulta ao registry interrompida", e);
        }
    }

    private String resolveVersion(String override) {
        if (override != null && !override.isBlank()) {
            return override;
        }
        if (configuredVersion.isPresent() && !configuredVersion.get().isBlank()) {
            return configuredVersion.get();
        }
        return TIMESTAMP.format(Instant.now());
    }

    private String downloadUrl(String version) {
        return apiUrl + "/projects/" + encode(projectId.get())
                + "/packages/generic/" + encode(packageName) + "/" + encode(version)
                + "/" + encode(fileName);
    }

    private void validateConfig() {
        if (projectId.isEmpty() || projectId.get().isBlank()
                || token.isEmpty() || token.get().isBlank()) {
            throw new IllegalStateException(
                    "Registry não configurado: defina CI_PROJECT_ID e GITLAB_PACKAGE_TOKEN (ou --skip para rodar local)");
        }
    }

    private String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private String bodyOf(HttpResponse<byte[]> response) {
        return new String(response.body(), StandardCharsets.UTF_8);
    }
}
