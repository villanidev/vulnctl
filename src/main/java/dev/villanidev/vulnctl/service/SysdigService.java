package dev.villanidev.vulnctl.service;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.rest.client.inject.RestClient;

import dev.villanidev.vulnctl.client.SysdigClient;
import dev.villanidev.vulnctl.client.SysdigClient.SysdigFinding;
import dev.villanidev.vulnctl.client.SysdigClient.SysdigPage;
import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

@ApplicationScoped
public class SysdigService {

    @RestClient
    SysdigClient client;

    @Inject
    DatabaseService db;

    @ConfigProperty(name = "sysdig.severities", defaultValue = "critical,high")
    String severities;

    @ConfigProperty(name = "sysdig.page-limit", defaultValue = "100")
    int pageLimit;

    @ConfigProperty(name = "sysdig.max-pages", defaultValue = "1000")
    int maxPages;

    public int fetchAndUpsert(boolean dryRun, String severitiesOverride, Integer pageLimitOverride) {
        Set<String> list = severities(severitiesOverride);
        int limit = pageLimitOverride != null ? pageLimitOverride : pageLimit;
        int total = 0;
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<Integer>> futures = list.stream()
                    .map(severity -> exec.submit(() -> paginate(severity, limit, dryRun)))
                    .toList();
            for (Future<Integer> future : futures) {
                total += future.get();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Fetch interrompido", e);
        } catch (java.util.concurrent.ExecutionException e) {
            throw new IllegalStateException("Falha ao buscar vulnerabilidades no Sysdig", e.getCause());
        }
        return total;
    }

    private int paginate(String severity, int limit, boolean dryRun) {
        int count = 0;
        String cursor = null;
        for (int page = 0; page < maxPages; page++) {
            SysdigPage result = client.results(severity, cursor, limit);
            List<SysdigFinding> results = result.results() == null ? List.of() : result.results();
            if (results.isEmpty()) {
                break;
            }
            count += store(results, dryRun);
            cursor = result.cursor();
            if (cursor == null || cursor.isBlank()) {
                break;
            }
        }
        Log.infof("Sysdig: severity=%s dryRun=%s -> %d item(ns)", severity, dryRun, count);
        return count;
    }

    private int store(List<SysdigFinding> findings, boolean dryRun) {
        if (dryRun) {
            Set<String> existing = db.existingFingerprints();
            int wouldInsert = 0;
            for (SysdigFinding f : findings) {
                if (f.image() != null && f.cve() != null && f.severity() != null
                        && !existing.contains(dev.villanidev.vulnctl.util.Fingerprint
                        .finding(f.image(), f.cve(), f.packageName(), f.packageVersion(), f.severity()))) {
                    wouldInsert++;
                }
            }
            return wouldInsert;
        }
        return db.upsertFindings(findings);
    }

    private Set<String> severities(String override) {
        String raw = override != null && !override.isBlank() ? override : severities;
        Set<String> list = new HashSet<>();
        for (String s : raw.split(",")) {
            if (!s.isBlank()) {
                list.add(s.trim().toLowerCase());
            }
        }
        if (list.isEmpty()) {
            throw new IllegalStateException("Nenhuma severidade configurada (SYSDIG_SEVERITIES)");
        }
        return list;
    }
}
