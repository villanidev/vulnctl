package dev.villanidev.vulnctl.client;

import java.util.List;
import java.util.Map;

import org.eclipse.microprofile.rest.client.inject.RegisterRestClient;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;

@RegisterRestClient(configKey = "jira")
public interface JiraClient {

    @POST
    @Path("/rest/api/3/issue")
    @Consumes(MediaType.APPLICATION_JSON)
    CreatedIssue createIssue(IssueRequest request);

    @POST
    @Path("/rest/api/3/search/jql")
    @Consumes(MediaType.APPLICATION_JSON)
    SearchResponse search(SearchRequest request);

    @POST
    @Path("/rest/api/3/issue/{key}/transitions")
    @Consumes(MediaType.APPLICATION_JSON)
    void transition(@PathParam("key") String key, TransitionRequest request);

    @GET
    @Path("/rest/api/3/issue/{key}")
    IssueDetail getIssue(@PathParam("key") String key, @QueryParam("fields") String fields);

    @GET
    @Path("/rest/api/3/user/search")
    List<JiraUser> findUsers(@QueryParam("query") String query);

    record IssueRequest(Map<String, Object> fields) {
    }

    record CreatedIssue(String id, String key) {
    }

    record SearchRequest(String jql, Integer maxResults, List<String> fields) {
    }

    record SearchResponse(List<Issue> issues) {
    }

    record Issue(String id, String key) {
    }

    record IssueDetail(String id, String key, IssueFields fields) {
    }

    record IssueFields(IssueStatus status) {
    }

    record IssueStatus(String name) {
    }

    record TransitionRequest(Map<String, Object> transition) {
    }

    record JiraUser(String accountId, String emailAddress) {
    }
}
