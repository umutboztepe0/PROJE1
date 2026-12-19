package com.atmbank.config;

import com.atmbank.entity.Role;
import com.atmbank.entity.User;
import com.atmbank.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminSeederTest {

    private static final String STRONG_PASSWORD = "Adm1nStrongPass!";

    @Mock
    private UserRepository userRepository;
    @Mock
    private PasswordEncoder passwordEncoder;

    private AdminSeeder seeder(String username, String email, String password) {
        return new AdminSeeder(userRepository, passwordEncoder, username, email, password);
    }

    @Test
    @DisplayName("creates an ADMIN with a hashed password when configured")
    void createsAdmin() {
        when(userRepository.existsByUsername("admin")).thenReturn(false);
        when(userRepository.existsByEmail("admin@example.com")).thenReturn(false);
        when(passwordEncoder.encode(STRONG_PASSWORD)).thenReturn("$2a$10$adminhash");

        seeder("Admin", "admin@example.com", STRONG_PASSWORD).run(null);

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        User saved = captor.getValue();
        assertThat(saved.getUsername()).isEqualTo("admin");
        assertThat(saved.getRole()).isEqualTo(Role.ADMIN);
        assertThat(saved.getPasswordHash()).isEqualTo("$2a$10$adminhash");
    }

    @Test
    @DisplayName("does nothing when credentials are not configured")
    void skipsWhenNotConfigured() {
        seeder("", "", "").run(null);
        seeder("admin", "admin@example.com", "").run(null);

        verifyNoInteractions(userRepository, passwordEncoder);
    }

    @Test
    @DisplayName("does nothing when the admin already exists")
    void skipsWhenExists() {
        when(userRepository.existsByUsername("admin")).thenReturn(true);

        seeder("admin", "admin@example.com", STRONG_PASSWORD).run(null);

        verify(userRepository, never()).save(any());
    }

    @Test
    @DisplayName("refuses a weak admin password")
    void rejectsWeakPassword() {
        when(userRepository.existsByUsername("admin")).thenReturn(false);
        when(userRepository.existsByEmail("admin@example.com")).thenReturn(false);

        assertThatThrownBy(() -> seeder("admin", "admin@example.com", "short").run(null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 12");
        verify(userRepository, never()).save(any());
    }
}
