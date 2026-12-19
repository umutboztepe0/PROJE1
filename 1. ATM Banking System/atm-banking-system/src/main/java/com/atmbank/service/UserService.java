package com.atmbank.service;

import com.atmbank.dto.UserResponse;

public interface UserService {

    UserResponse getByUsername(String username);
}
