package com.atmbank.controller;

import com.atmbank.config.SecurityConfig;
import com.atmbank.dto.UserResponse;
import com.atmbank.entity.Role;
import com.atmbank.entity.User;
import com.atmbank.exception.GlobalExceptionHandler;
import com.atmbank.exception.ResourceNotFoundException;
import com.atmbank.security.AppUserDetails;
import com.atmbank.security.CustomUserDetailsService;
import com.atmbank.security.JwtService;
import com.atmbank.security.RestSecurityExceptionHandler;
import com.atmbank.service.UserService;
import io.jsonwebtoken.MalformedJwtException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;

import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(UserController.class)
@Import({SecurityConfig.class, RestSecurityExceptionHandler.class, GlobalExceptionHandler.class})
class UserControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private UserService userService;
    @MockitoBean
    private JwtService jwtService;
    @MockitoBean
    private CustomUserDetailsService userDetailsService;

    private static AppUserDetails principal(String username, Role role) {
        return new AppUserDetails(new User(username, username + "@example.com", "hash", "Test " + username, role));
    }

    @Test
    @DisplayName("GET /users/me without a token returns 401 with the JSON error body")
    void meUnauthenticated() throws Exception {
        mockMvc.perform(get("/api/v1/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Authentication is required to access this resource"));
    }

    @Test
    @DisplayName("GET /users/me with a garbage bearer token returns 401")
    void meGarbageToken() throws Exception {
        when(jwtService.extractUsername("garbage")).thenThrow(new MalformedJwtException("bad"));

        mockMvc.perform(get("/api/v1/users/me").header("Authorization", "Bearer garbage"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("GET /users/me returns the authenticated user's profile")
    void meAuthenticated() throws Exception {
        when(userService.getByUsername("alice")).thenReturn(
                new UserResponse(1L, "alice", "alice@example.com", "Alice Doe", Role.USER, Instant.now()));

        mockMvc.perform(get("/api/v1/users/me").with(user(principal("alice", Role.USER))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test
    @DisplayName("GET /users/me for a user that no longer exists returns 404")
    void meNotFound() throws Exception {
        when(userService.getByUsername("alice")).thenThrow(new ResourceNotFoundException("User not found"));

        mockMvc.perform(get("/api/v1/users/me").with(user(principal("alice", Role.USER))))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("User not found"));
    }

    @Test
    @DisplayName("a USER cannot reach /api/v1/admin/** (403), unauthenticated gets 401")
    void adminAreaRoleChecks() throws Exception {
        mockMvc.perform(get("/api/v1/admin/anything").with(user(principal("alice", Role.USER))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));

        mockMvc.perform(get("/api/v1/admin/anything"))
                .andExpect(status().isUnauthorized());
    }
}
