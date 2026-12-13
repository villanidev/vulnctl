package dev.villanidev.vulnctl.client;

import org.eclipse.microprofile.rest.client.inject.RegisterRestClient;

import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;

/**
 * API de vulnerabilidades do Sysdig.
 * Ajuste os @JsonProperty se os campos da sua instância diferirem.
 */
@Path("/api/v2/vulnerabilities")
@RegisterRestClient(configKey = "sysdig")
public interface SysdigClient {

    @GET
    @Path("/results")
    SysdigPage results(@QueryParam("severity") String severity,
                       @QueryParam("cursor") String cursor,
                       @QueryParam("limit") Integer limit);

    record SysdigPage(
            @JsonProperty("results") List<SysdigFinding> results,
            @JsonProperty("cursor") String cursor) {
    }

    record SysdigFinding(
            @JsonProperty("cveId") String cve,
            @JsonProperty("imageName") String image,
            @JsonProperty("severity") String severity,
            @JsonProperty("packageName") String packageName,
            @JsonProperty("packageVersion") String packageVersion,
            @JsonProperty("fixVersion") String fixVersion) {
    }
}
