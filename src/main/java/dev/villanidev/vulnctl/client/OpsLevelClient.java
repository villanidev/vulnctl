package dev.villanidev.vulnctl.client;

import java.util.List;
import java.util.Map;

import org.eclipse.microprofile.rest.client.inject.RegisterRestClient;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.MediaType;

@RegisterRestClient(configKey = "opslevel")
public interface OpsLevelClient {

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    OpsLevelResponse execute(OpsLevelRequest request);

    record OpsLevelRequest(String query, Map<String, Object> variables) {
    }

    record OpsLevelResponse(OpsLevelData data, List<GraphQLError> errors) {
    }

    record OpsLevelData(OpsLevelAccount account) {
    }

    record OpsLevelAccount(OpsLevelService service) {
    }

    record OpsLevelService(String name, OpsLevelOwner owner) {
    }

    record OpsLevelOwner(String name, String email) {
    }

    record GraphQLError(String message) {
    }
}
