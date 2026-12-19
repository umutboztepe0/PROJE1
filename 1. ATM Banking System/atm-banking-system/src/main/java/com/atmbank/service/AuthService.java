package com.atmbank.service;

import com.atmbank.dto.AuthResponse;
import com.atmbank.dto.LoginRequest;
import com.atmbank.dto.RegisterRequest;
import com.atmbank.dto.UserResponse;

public interface AuthService {

    UserResponse register(RegisterRequest request);

    AuthResponse login(LoginRequest request);
}
