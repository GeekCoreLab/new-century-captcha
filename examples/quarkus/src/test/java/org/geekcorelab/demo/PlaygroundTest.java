package org.geekcorelab.demo;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

@QuarkusTest
class PlaygroundTest {
    private ValidatableResponse issue(String mode, String scope, boolean allow, int risk) {
        return given().contentType(ContentType.JSON)
                .body(Map.of("mode", mode, "scope", scope, "allowAutomation", allow, "risk", risk,
                        "threshold", 70, "ttl", 120, "difficulty", mode.endsWith("pow") ? 8 : 2,
                        "count", 3, "tolerance", 6, "language", "java"))
                .post("/api/issue").then();
    }

    private ValidatableResponse agent(String id) {
        return given().contentType(ContentType.JSON).body(Map.of("id", id, "agent", true, "allowAutomation", true))
                .post("/api/verify").then().statusCode(200);
    }

    @Test
    void checksPolicyAndScopeAndConsumesOnlyOnce() {
        String denied = issue("human-verification", "export", false, 20).extract().path("id");
        agent(denied).body("valid", is(false), "reasonCode", equalTo("AUTOMATION_NOT_ALLOWED"));
        String wrongScope = issue("human-verification", "login", true, 20).extract().path("id");
        agent(wrongScope).body("valid", is(false));
        String allowed = issue("human-verification", "export", true, 20).extract().path("id");
        agent(allowed).body("valid", is(true), "metadata.actor", equalTo("VERIFIED_AUTOMATION"));
        agent(allowed).body("valid", is(false), "reasonCode", equalTo("NOT_PENDING"));
    }

    @Test
    void servesThePageAndIssuesAllChallengeTypes() {
        given().get("/").then().statusCode(200).body(containsString("验证实验室"));
        given().get("/api/config").then().statusCode(200).body("languages", hasSize(12));
        for (String mode : new String[]{"svg-slider", "svg-rotate", "svg-math", "coding", "pow", "batch-pow"}) {
            issue(mode, "login", false, 20).statusCode(200).body("providerId", equalTo(mode), "id", not(emptyString()));
        }
        issue("adaptive", "login", false, 30).body("providerId", equalTo("svg-math"));
        issue("adaptive", "login", false, 70).body("providerId", equalTo("svg-rotate"));
        issue("adaptive", "login", false, 71).body("providerId", equalTo("svg-slider"));
    }

    @Test
    void rejectsInvalidSettingsAndAnswers() {
        issue("unknown", "login", false, 20).statusCode(400);
        issue("pow", "invalid.scope", false, 20).statusCode(400);
        issue("adaptive", "login", false, 101).statusCode(400);
        String id = issue("batch-pow", "export", false, 20).body("metadata.count", equalTo(3)).extract().path("id");
        given().contentType(ContentType.JSON).body(Map.of("id", id, "response", "invalid"))
                .post("/api/verify").then().statusCode(200).body("valid", is(false));
    }
}
