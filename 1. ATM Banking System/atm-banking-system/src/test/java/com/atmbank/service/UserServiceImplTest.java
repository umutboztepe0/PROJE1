package com.atmbank.service;

import com.atmbank.dto.UserResponse;
import com.atmbank.entity.Role;
import com.atmbank.entity.User;
import com.atmbank.exception.ResourceNotFoundException;
import com.atmbank.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceImplTest {

    @Mock
    private UserRepository userRepository;

    @InjectMocks
    private UserServiceImpl userService;

    @Test
    @DisplayName("returns the profile without exposing the password hash")
    void getByUsername() {
        User user = new User("alice", "alice@example.com", "hash", "Alice Doe", Role.USER);
        when(userRepository.findByUsername("alice")).thenReturn(Optional.of(user));

        UserResponse response = userService.getByUsername("alice");

        assertThat(response.username()).isEqualTo("alice");
        assertThat(response.email()).isEqualTo("alice@example.com");
        assertThat(response.fullName()).isEqualTo("Alice Doe");
        assertThat(response.role()).isEqualTo(Role.USER);
        assertThat(response.toString()).doesNotContain("hash");
    }

    @Test
    @DisplayName("throws when the user does not exist")
    void notFound() {
        when(userRepository.findByUsername("ghost")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.getByUsername("ghost"))
                .isInstanceOf(ResourceNotFoundException.class);
    }
}
