package dev.villanidev.vulnctl.service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.rest.client.inject.RestClient;

import dev.villanidev.vulnctl.client.JiraClient;
import dev.villanidev.vulnctl.client.JiraClient.CreatedIssue;
import dev.villanidev.vulnctl.client.JiraClient.IssueDetail;
import dev.villanidev.vulnctl.client.JiraClient.IssueRequest;
import dev.villanidev.vulnctl.client.JiraClient.SearchRequest;
import dev.villanidev.vulnctl.client.JiraClient.SearchResponse;
import dev.villanidev.vulnctl.client.JiraClient.TransitionRequest;
import dev.villanidev.vulnctl.model.FindingRow;
import dev.villanidev.vulnctl.model.VulnGroup;
import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

@ApplicationScoped
public class TicketService {

    private static final int CONCURRENCY = 4;

    @RestClient
    JiraClient jira;

    @Inject
    DatabaseService db;

    @ConfigProperty(name = "jira.project-key")
    Optional<String> projectKey;

    @ConfigProperty(name = "jira.project-id")
    Optional<String> projectId;

    @ConfigProperty(name = "jira.issue-type-id")
    Optional<String> issueTypeId;

    @ConfigProperty(name = "jira.transition.pre-triage-id")
    Optional<String> preTriageTransitionId;

    @ConfigProperty(name = "jira.pre-triage-status-name", defaultValue = "Pré-triagem")
    String preTriageStatusName;

    /**
     * Reconcilia grupos pendentes (status NEW) no Jira: cria ou reaproveita o ticket
     * existente (JQL por label), garante a transição para pré-triagem e grava o estado.
     * Caminho feliz: 2 chamadas (create + transition). Na reconciliação (crash entre
     * create e transition) há uma chamada extra de leitura de status.
     *
     * @return exit code: 0 se todos os grupos foram processados, 1 se algum falhou
     */
    public int createOrReconcile(boolean dryRun, Integer maxGroups) {
        validateConfig();
        List<FindingRow> rows = db.findByStatus(DatabaseService.STATUS_NEW);
        List<VulnGroup> groups = VulnGroup.group(rows);
        if (maxGroups != null && maxGroups > 0 && groups.size() > maxGroups) {
            groups = groups.subList(0, maxGroups);
        }
        if (groups.isEmpty()) {
            Log.info("Jira: nenhum grupo pendente de ticket");
            return 0;
        }
        boolean[] failures = {false};
        try (ExecutorService exec = Executors.newFixedThreadPool(CONCURRENCY,
                Thread.ofVirtual().factory())) {
            List<Future<?>> futures = groups.stream()
                    .map(group -> exec.submit(() -> {
                        try {
                            ensureTicket(group, dryRun);
                        } catch (Exception e) {
                            failures[0] = true;
                            Log.errorf(e, "Jira: falha ao processar grupo %s", group.cve());
                        }
                    }))
                    .toList();
            for (Future<?> future : futures) {
                future.get();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Criação de tickets interrompida", e);
        } catch (java.util.concurrent.ExecutionException e) {
            throw new IllegalStateException("Falha ao criar tickets", e.getCause());
        }
        return failures[0] ? 1 : 0;
    }

    private void ensureTicket(VulnGroup group, boolean dryRun) {
        if (dryRun) {
            Log.infof("Jira[dry-run]: criaria ticket para %s (%d imagem(ns), label=%s)",
                    group.cve(), group.findings().size(), group.label());
            return;
        }
        SearchResponse search = jira.search(new SearchRequest(
                "project = " + projectKey.orElseThrow() + " AND labels = \"" + group.label() + "\"",
                1, List.of("key")));
        String key;
        if (search.issues() != null && !search.issues().isEmpty()) {
            key = search.issues().get(0).key();
            reconcileTransition(key);
            Log.infof("Jira: ticket %s reaproveitado para %s", key, group.cve());
        } else {
            key = createTicket(group);
            Log.infof("Jira: ticket %s criado para %s", key, group.cve());
        }
        db.markTicketed(group.fingerprints(), key);
    }

    private String createTicket(VulnGroup group) {
        String ownerEmail = group.primaryOwnerEmail();
        String accountId = ownerEmail != null ? resolveAccountId(ownerEmail) : null;

        List<String> labels = new ArrayList<>(List.of("sysdig", group.label()));
        if (accountId == null) {
            labels.add("needs-owner");
        }

        Map<String, Object> fields = new LinkedHashMap<>();
        if (projectId.isPresent() && !projectId.get().isBlank()) {
            fields.put("project", Map.of("id", projectId.get()));
        } else {
            fields.put("project", Map.of("key", projectKey.get()));
        }
        fields.put("issuetype", Map.of("id", issueTypeId.get()));
        fields.put("summary", "[Sysdig] " + group.cve() + " — "
                + group.findings().size() + " imagem(ns) afetada(s)");
        fields.put("description", buildDescription(group));
        fields.put("priority", Map.of("name", priorityFor(group.maxSeverity())));
        if (accountId != null) {
            fields.put("assignee", Map.of("id", accountId));
        }
        fields.put("labels", labels);

        CreatedIssue created = jira.createIssue(new IssueRequest(fields));
        jira.transition(created.key(), new TransitionRequest(Map.of("transition", Map.of("id", preTriageTransitionId.get()))));
        return created.key();
    }

    private void reconcileTransition(String key) {
        IssueDetail detail = jira.getIssue(key, "status");
        String currentStatus = detail.fields() != null && detail.fields().status() != null
                ? detail.fields().status().name()
                : null;
        if (!preTriageStatusName.equals(currentStatus)) {
            jira.transition(key, new TransitionRequest(
                    Map.of("transition", Map.of("id", preTriageTransitionId.get()))));
        }
    }

    private String resolveAccountId(String email) {
        String cached = db.cachedAccountId(email);
        if (cached != null && !cached.isBlank()) {
            return cached;
        }
        List<dev.villanidev.vulnctl.client.JiraClient.JiraUser> users = jira.findUsers(email);
        String accountId = users == null ? null : users.stream()
                .filter(u -> u.emailAddress() != null && u.emailAddress().equalsIgnoreCase(email))
                .map(dev.villanidev.vulnctl.client.JiraClient.JiraUser::accountId)
                .findFirst()
                .orElse(null);
        if (accountId == null) {
            Log.warnf("Jira: usuário não encontrado para %s — ticket sem assignee", email);
            return null;
        }
        db.cacheAccountId(email, accountId);
        return accountId;
    }

    private String priorityFor(String severity) {
        return switch (severity == null ? "" : severity.trim().toUpperCase()) {
            case "CRITICAL" -> "Highest";
            case "HIGH" -> "High";
            case "MEDIUM" -> "Medium";
            default -> "Low";
        };
    }

    private Map<String, Object> buildDescription(VulnGroup group) {
        List<Map<String, Object>> blocks = new ArrayList<>();
        blocks.add(paragraph("Vulnerabilidade " + group.cve()
                + " (severidade máxima: " + group.maxSeverity() + ")"
                + " detectada pelo Sysdig em " + group.findings().size() + " imagem(ns)."));
        blocks.add(bulletList(group.findings().stream()
                .map(f -> {
                    String owner = f.ownerEmail() != null && !f.ownerEmail().isBlank()
                            ? " — owner: " + f.ownerEmail()
                            : " — owner: não identificado";
                    String fix = f.fixVersion() != null && !f.fixVersion().isBlank()
                            ? " — correção disponível: " + f.fixVersion()
                            : "";
                    return f.image() + " | " + f.packageName() + " " + f.packageVersion() + fix + owner;
                })
                .toList()));
        blocks.add(paragraph("Ticket criado automaticamente pela pipeline vulnctl (GitLab)."));
        return Map.of("type", "doc", "version", 1, "content", blocks);
    }

    private Map<String, Object> paragraph(String text) {
        return Map.of("type", "paragraph", "content",
                List.of(Map.of("type", "text", "text", text)));
    }

    private Map<String, Object> bulletList(List<String> items) {
        List<Map<String, Object>> listItems = items.stream()
                .map(text -> Map.<String, Object>of("type", "listItem", "content", List.of(paragraph(text))))
                .toList();
        return Map.of("type", "bulletList", "content", listItems);
    }

    private void validateConfig() {
        List<String> missing = new ArrayList<>();
        if (projectKey.isEmpty() || projectKey.get().isBlank()) {
            missing.add("JIRA_PROJECT_KEY");
        }
        if (issueTypeId.isEmpty() || issueTypeId.get().isBlank()) {
            missing.add("JIRA_ISSUE_TYPE_ID");
        }
        if (preTriageTransitionId.isEmpty() || preTriageTransitionId.get().isBlank()) {
            missing.add("JIRA_TRANSITION_PRE_TRIAGE_ID");
        }
        if (!missing.isEmpty()) {
            throw new IllegalStateException("Configuração Jira ausente: " + String.join(", ", missing));
        }
    }
}
