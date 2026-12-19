package com.atmbank.controller;

import com.atmbank.config.SecurityConfig;
import com.atmbank.dto.AuthResponse;
import com.atmbank.dto.RegisterRequest;
import com.atmbank.dto.UserResponse;
import com.atmbank.entity.Role;
import com.atmbank.exception.DuplicateResourceException;
import com.atmbank.exception.GlobalExceptionHandler;
import com.atmbank.security.CustomUserDetailsService;
import com.atmbank.security.JwtService;
import com.atmbank.security.RestSecurityExceptionHandler;
import com.atmbank.service.AuthService;
import com.atmbank.service.UserService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@Import({SecurityConfig.class, RestSecurityExceptionHandler.class, GlobalExceptionHandler.class})
class AuthControllerTest {

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private AuthService authService;
    // Collaborators required by SecurityConfig / the JWT filter
    @MockitoBean
    private JwtService jwtService;
    @MockitoBean
    private CustomUserDetailsService userDetailsService;
    // Needed because UserController is not loaded, but keep context minimal and explicit
    @MockitoBean
    private UserService userService;

    private String json(Object value) throws Exception {
        return objectMapper.writeValueAsString(value);
    }

    @Test
    @DisplayName("POST /register returns 201 without any password data")
    void registerCreated() throws Exception {
        when(authService.register(any(RegisterRequest.class))).thenReturn(
                new UserResponse(1L, "alice", "alice@example.com", "Alice Doe", Role.USER, Instant.now()));

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of(
                                "username", "alice",
                                "email", "alice@example.com",
                                "password", "S3curePass123",
                                "fullName", "Alice Doe"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test
    @DisplayName("POST /register with invalid fields returns 400 and per-field violations")
    void registerValidationFails() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of(
                                "username", "a",
                                "email", "not-an-email",
                                "password", "short",
                                "fullName", ""))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Validation failed"))
                .andExpect(jsonPath("$.violations").isArray())
                .andExpect(jsonPath("$.violations.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(4)));

        verifyNoInteractions(authService);
    }

    @Test
    @DisplayName("POST /register ignores a client-supplied role (no mass assignment)")
    void registerIgnoresRole() throws Exception {
        when(authService.register(any(RegisterRequest.class))).thenReturn(
                new UserResponse(1L, "mallory", "m@example.com", "Mallory", Role.USER, Instant.now()));

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"mallory","email":"m@example.com",
                                 "password":"S3curePass123","fullName":"Mallory","role":"ADMIN"}"""))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    @DisplayName("POST /register with a taken username returns 409")
    void registerDuplicate() throws Exception {
        when(authService.register(any(RegisterRequest.class)))
                .thenThrow(new DuplicateResourceException("Username is already taken"));

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of(
                                "username", "alice",
                                "email", "alice@example.com",
                                "password", "S3curePass123",
                                "fullName", "Alice Doe"))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409))
                .andExpect(jsonPath("$.message").value("Username is already taken"));
    }

    @Test
    @DisplayName("POST /login returns the bearer token")
    void loginOk() throws Exception {
        when(authService.login(any())).thenReturn(AuthResponse.bearer("jwt-token", 900));

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "alice", "password", "S3curePass123"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("jwt-token"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresInSeconds").value(900));
    }

    @Test
    @DisplayName("POST /login with wrong credentials returns a generic 401")
    void loginBadCredentials() throws Exception {
        when(authService.login(any())).thenThrow(new BadCredentialsException("internal detail"));

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("username", "alice", "password", "wrong"))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid username or password"));
    }

    @Test
    @DisplayName("POST /login with a blank body returns 400")
    void loginValidation() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("malformed JSON returns 400 with the standard error body")
    void malformedJson() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{not json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.message").value("Malformed or unreadable request body"));
    }
}
