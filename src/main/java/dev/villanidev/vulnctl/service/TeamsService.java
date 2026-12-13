package dev.villanidev.vulnctl.service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.rest.client.inject.RestClient;

import dev.villanidev.vulnctl.client.TeamsWebhook;
import dev.villanidev.vulnctl.client.TeamsWebhook.Fact;
import dev.villanidev.vulnctl.client.TeamsWebhook.Section;
import dev.villanidev.vulnctl.client.TeamsWebhook.TeamsMessage;
import dev.villanidev.vulnctl.model.FindingRow;
import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

@ApplicationScoped
public class TeamsService {

    private static final int MAX_FACTS = 20;

    @RestClient
    TeamsWebhook teams;

    @Inject
    DatabaseService db;

    @ConfigProperty(name = "jira.base-url")
    String jiraBaseUrl;

    public int notifyPending(boolean dryRun) {
        List<FindingRow> pending = db.findByStatus(
                DatabaseService.STATUS_NEW, DatabaseService.STATUS_PRE_TRIAGE);
        if (pending.isEmpty()) {
            Log.info("Teams: nada pendente de notificação");
            return 0;
        }
        Map<String, List<FindingRow>> byTicket = pending.stream()
                .collect(Collectors.groupingBy(
                        f -> f.ticketKey() != null ? f.ticketKey() : "(sem ticket)",
                        LinkedHashMap::new,
                        Collectors.toList()));

        TeamsMessage message = buildMessage(pending.size(), byTicket);
        if (dryRun) {
            Log.infof("Teams[dry-run]: enviaria mensagem com %d ticket(s)/grupo(s) cobrindo %d finding(s)",
                    byTicket.size(), pending.size());
            return pending.size();
        }
        teams.post(message);
        db.markNotified(pending.stream().map(FindingRow::fingerprint).toList());
        Log.infof("Teams: notificação enviada (%d finding(s), %d ticket(s)/grupo(s))",
                pending.size(), byTicket.size());
        return pending.size();
    }

    private TeamsMessage buildMessage(int totalFindings, Map<String, List<FindingRow>> byTicket) {
        List<Fact> facts = new ArrayList<>();
        int shown = 0;
        for (Map.Entry<String, List<FindingRow>> entry : byTicket.entrySet()) {
            if (shown >= MAX_FACTS) {
                break;
            }
            FindingRow first = entry.getValue().get(0);
            String link = first.ticketKey() != null && !jiraBaseUrl.isBlank()
                    ? jiraBaseUrl + "/browse/" + first.ticketKey()
                    : "(sem ticket — falha ou severidade baixa)";
            facts.add(new Fact(
                    first.cve() + " (" + first.severity() + ")",
                    link + " — " + entry.getValue().size() + " imagem(ns)"));
            shown++;
        }
        int remaining = byTicket.size() - shown;
        if (remaining > 0) {
            facts.add(new Fact("…", "mais " + remaining + " grupo(s) não exibido(s)"));
        }
        return new TeamsMessage(
                "MessageCard",
                "http://schema.org/extensions",
                totalFindings + " nova(s) vulnerabilidade(s) detectada(s)",
                "FF0000",
                List.of(new Section(
                        "🔴 Vulnerabilidades Critical/High — Sysdig",
                        "Encontrados **" + totalFindings + "** item(ns) novo(s) em "
                                + byTicket.size() + " ticket(s)/grupo(s) no Jira.",
                        facts)));
    }
}
