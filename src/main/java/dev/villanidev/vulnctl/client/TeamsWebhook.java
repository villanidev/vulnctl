package dev.villanidev.vulnctl.client;

import java.util.List;

import org.eclipse.microprofile.rest.client.inject.RegisterRestClient;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.core.MediaType;

@RegisterRestClient(configKey = "teams")
public interface TeamsWebhook {

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    void post(TeamsMessage message);

    record TeamsMessage(String type, String context, String summary,
                        String themeColor, List<Section> sections) {
    }

    record Section(String activityTitle, String text, List<Fact> facts) {
    }

    record Fact(String name, String value) {
    }
}
