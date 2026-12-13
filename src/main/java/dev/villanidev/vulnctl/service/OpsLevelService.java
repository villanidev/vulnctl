package dev.villanidev.vulnctl.service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.rest.client.inject.RestClient;

import dev.villanidev.vulnctl.client.OpsLevelClient;
import dev.villanidev.vulnctl.client.OpsLevelClient.OpsLevelRequest;
import dev.villanidev.vulnctl.client.OpsLevelClient.OpsLevelResponse;
import dev.villanidev.vulnctl.model.FindingRow;
import dev.villanidev.vulnctl.util.ImageAlias;
import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

@ApplicationScoped
public class OpsLevelService {

    private static final String SERVICE_QUERY = """
            query($alias: String!) {
              account {
                service(alias: $alias) {
                  name
                  owner { ... on Team { name email } }
                }
              }
            }
            """;

    @RestClient
    OpsLevelClient client;

    @Inject
    DatabaseService db;

    @ConfigProperty(name = "opslevel.alias-mode", defaultValue = "path")
    String aliasMode;

    public int resolvePendingOwners(boolean dryRun, String aliasModeOverride) {
        String mode = aliasModeOverride != null && !aliasModeOverride.isBlank() ? aliasModeOverride : aliasMode;
        List<FindingRow> pending = db.findPendingForOwners();
        if (pending.isEmpty()) {
            Log.info("OpsLevel: nenhum finding pendente de owner");
            return 0;
        }
        Map<String, List<FindingRow>> byAlias = pending.stream()
                .collect(java.util.stream.Collectors.groupingBy(
                        f -> ImageAlias.resolve(f.image(), mode),
                        LinkedHashMap::new,
                        java.util.stream.Collectors.toList()));

        int resolved = 0;
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<Integer>> futures = byAlias.entrySet().stream()
                    .map(entry -> exec.submit(() -> lookup(entry.getKey(), entry.getValue(), dryRun)))
                    .toList();
            for (Future<Integer> future : futures) {
                resolved += future.get();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Resolução de owners interrompida", e);
        } catch (java.util.concurrent.ExecutionException e) {
            throw new IllegalStateException("Falha na API do OpsLevel", e.getCause());
        }
        Log.infof("OpsLevel: %d alias(es) consultados, %d finding(s) com owner", byAlias.size(), resolved);
        return resolved;
    }

    private int lookup(String alias, List<FindingRow> findings, boolean dryRun) {
        if (dryRun) {
            Log.infof("OpsLevel[dry-run]: alias=%s findings=%d", alias, findings.size());
            return 0;
        }
        Optional<String> ownerEmail = findOwnerEmail(alias);
        if (ownerEmail.isEmpty()) {
            findings.forEach(f -> db.updateOwner(f.fingerprint(), null, DatabaseService.OWNER_NEEDS_OWNER));
            Log.warnf("OpsLevel: owner não encontrado para alias=%s (%d finding(s))", alias, findings.size());
            return 0;
        }
        findings.forEach(f -> db.updateOwner(f.fingerprint(), ownerEmail.get(), DatabaseService.OWNER_RESOLVED));
        return findings.size();
    }

    private Optional<String> findOwnerEmail(String alias) {
        Map<String, Object> variables = Map.of("alias", alias);
        OpsLevelResponse response = client.execute(new OpsLevelRequest(SERVICE_QUERY, variables));
        if (response.errors() != null && !response.errors().isEmpty()) {
            Log.warnf("OpsLevel: GraphQL retornou erros para alias=%s: %s", alias, response.errors().get(0).message());
            return Optional.empty();
        }
        if (response.data() == null || response.data().account() == null
                || response.data().account().service() == null
                || response.data().account().service().owner() == null) {
            return Optional.empty();
        }
        String email = response.data().account().service().owner().email();
        if (email == null || email.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(email);
    }
}
