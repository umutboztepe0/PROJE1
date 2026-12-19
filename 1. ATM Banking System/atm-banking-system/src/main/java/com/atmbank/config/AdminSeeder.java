package com.atmbank.config;

import com.atmbank.entity.Role;
import com.atmbank.entity.User;
import com.atmbank.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * Creates the first ADMIN user from environment variables
 * (ADMIN_USERNAME, ADMIN_EMAIL, ADMIN_PASSWORD). Nothing is hard-coded.
 */
@Component
public class AdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);
    static final int MIN_PASSWORD_LENGTH = 12;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final String username;
    private final String email;
    private final String password;

    public AdminSeeder(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       @Value("${app.admin.username:}") String username,
                       @Value("${app.admin.email:}") String email,
                       @Value("${app.admin.password:}") String password) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.username = username;
        this.email = email;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (isBlank(username) || isBlank(email) || isBlank(password)) {
            log.info("Admin seeding skipped: ADMIN_USERNAME / ADMIN_EMAIL / ADMIN_PASSWORD not all set");
            return;
        }

        String normalizedUsername = username.trim().toLowerCase(Locale.ROOT);
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByUsername(normalizedUsername) || userRepository.existsByEmail(normalizedEmail)) {
            log.info("Admin seeding skipped: user already exists");
            return;
        }
        if (password.length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalStateException(
                    "ADMIN_PASSWORD must be at least " + MIN_PASSWORD_LENGTH + " characters");
        }

        userRepository.save(new User(
                normalizedUsername,
                normalizedEmail,
                passwordEncoder.encode(password),
                "System Administrator",
                Role.ADMIN));
        log.info("Admin user '{}' created", normalizedUsername);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
