package com.atmbank;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end check of Stage 1 against a real PostgreSQL: Flyway migration, JPA schema validation,
 * BCrypt, JWT issuing/validation and the security filter chain. Needs Docker. Run with `mvn verify`.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class AuthFlowIT {

    // 48 random bytes, Base64 - test-only value.
    private static final String TEST_JWT_SECRET =
            "dGVzdC1vbmx5LXNlY3JldC1rZXktZm9yLWludGVncmF0aW9uLXRlc3RzLTEyMzQ1Njc4OTA=";

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("app.jwt.secret", () -> TEST_JWT_SECRET);
        registry.add("app.admin.username", () -> "rootadmin");
        registry.add("app.admin.email", () -> "rootadmin@example.com");
        registry.add("app.admin.password", () -> "Adm1nStrongPass!");
    }

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;

    private String body(Map<String, String> fields) throws Exception {
        return objectMapper.writeValueAsString(fields);
    }

    private String loginAndGetToken(String username, String password) throws Exception {
        String response = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("username", username, "password", password))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        JsonNode json = objectMapper.readTree(response);
        return json.get("accessToken").asText();
    }

    @Test
    @DisplayName("register -> login -> /me works end to end; duplicate and bad password are rejected")
    void fullUserFlow() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of(
                                "username", "Alice",
                                "email", "alice@example.com",
                                "password", "S3curePass123",
                                "fullName", "Alice Doe"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.role").value("USER"));

        // same username, different case -> conflict (normalization + unique constraint)
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of(
                                "username", "ALICE",
                                "email", "other@example.com",
                                "password", "S3curePass123",
                                "fullName", "Other"))))
                .andExpect(status().isConflict());

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("username", "alice", "password", "WrongPass999"))))
                .andExpect(status().isUnauthorized());

        String token = loginAndGetToken("alice", "S3curePass123");

        mockMvc.perform(get("/api/v1/users/me").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.email").value("alice@example.com"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test
    @DisplayName("protected endpoints reject missing, tampered tokens; USER cannot reach admin area")
    void securityRules() throws Exception {
        mockMvc.perform(get("/api/v1/users/me"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/users/me").header("Authorization", "Bearer abc.def.ghi"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of(
                                "username", "bobby",
                                "email", "bobby@example.com",
                                "password", "S3curePass123",
                                "fullName", "Bobby"))))
                .andExpect(status().isCreated());
        String userToken = loginAndGetToken("bobby", "S3curePass123");

        mockMvc.perform(get("/api/v1/admin/anything").header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());

        // a token with a flipped signature character must be rejected
        String tampered = userToken.substring(0, userToken.length() - 2)
                + (userToken.endsWith("A") ? "B" : "A") + userToken.charAt(userToken.length() - 1);
        mockMvc.perform(get("/api/v1/users/me").header("Authorization", "Bearer " + tampered))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("seeded admin from environment variables can log in with role ADMIN")
    void seededAdminCanLogin() throws Exception {
        String token = loginAndGetToken("rootadmin", "Adm1nStrongPass!");

        mockMvc.perform(get("/api/v1/users/me").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ADMIN"));
    }

    @Test
    @DisplayName("Swagger UI and health endpoints are public")
    void publicEndpoints() throws Exception {
        mockMvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mockMvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
    }
}
