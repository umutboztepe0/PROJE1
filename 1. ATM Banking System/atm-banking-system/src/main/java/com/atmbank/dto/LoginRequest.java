package com.atmbank.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

public record LoginRequest(
        @Schema(example = "alice")
        @NotBlank(message = "Username is required")
        String username,

        @Schema(example = "S3curePass123")
        @NotBlank(message = "Password is required")
        String password
) {
    // Never leak the password through logs.
    @Override
    public String toString() {
        return "LoginRequest[username=" + username + ", password=***]";
    }
}
