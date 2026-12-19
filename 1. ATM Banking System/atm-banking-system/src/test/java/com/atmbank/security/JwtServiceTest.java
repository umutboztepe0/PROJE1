package com.atmbank.security;

import com.atmbank.entity.Role;
import com.atmbank.entity.User;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private static final String ISSUER = "atm-banking-system";

    private String secret;
    private JwtService jwtService;
    private AppUserDetails alice;

    @BeforeEach
    void setUp() {
        secret = randomBase64Secret(48);
        jwtService = new JwtService(secret, 15, ISSUER);
        alice = new AppUserDetails(new User("alice", "alice@example.com", "hash", "Alice", Role.USER));
    }

    @Test
    @DisplayName("generated token carries the username and is valid for that user")
    void generateAndValidate() {
        String token = jwtService.generateToken(alice);

        assertThat(jwtService.extractUsername(token)).isEqualTo("alice");
        assertThat(jwtService.isTokenValid(token, alice)).isTrue();
    }

    @Test
    @DisplayName("token contains the role as an authority claim")
    void tokenContainsRoles() {
        String token = jwtService.generateToken(alice);

        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
        Object roles = Jwts.parser().verifyWith(key).build()
                .parseSignedClaims(token).getPayload().get("roles");

        assertThat(roles).asList().containsExactly("ROLE_USER");
    }

    @Test
    @DisplayName("token is not valid for a different user")
    void notValidForOtherUser() {
        String token = jwtService.generateToken(alice);
        AppUserDetails bob = new AppUserDetails(new User("bob", "bob@example.com", "hash", "Bob", Role.USER));

        assertThat(jwtService.isTokenValid(token, bob)).isFalse();
    }

    @Test
    @DisplayName("expired token is rejected")
    void expiredTokenRejected() {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
        String expired = Jwts.builder()
                .subject("alice")
                .issuer(ISSUER)
                .issuedAt(new Date(System.currentTimeMillis() - 120_000))
                .expiration(new Date(System.currentTimeMillis() - 60_000))
                .signWith(key)
                .compact();

        assertThatThrownBy(() -> jwtService.extractUsername(expired)).isInstanceOf(ExpiredJwtException.class);
        assertThat(jwtService.isTokenValid(expired, alice)).isFalse();
    }

    @Test
    @DisplayName("token signed with another key is rejected")
    void wrongSignatureRejected() {
        JwtService other = new JwtService(randomBase64Secret(48), 15, ISSUER);
        String foreign = other.generateToken(alice);

        assertThatThrownBy(() -> jwtService.extractUsername(foreign)).isInstanceOf(JwtException.class);
        assertThat(jwtService.isTokenValid(foreign, alice)).isFalse();
    }

    @Test
    @DisplayName("token from another issuer is rejected")
    void wrongIssuerRejected() {
        JwtService other = new JwtService(secret, 15, "someone-else");
        String foreign = other.generateToken(alice);

        assertThatThrownBy(() -> jwtService.extractUsername(foreign)).isInstanceOf(JwtException.class);
    }

    @Test
    @DisplayName("malformed token is rejected")
    void malformedTokenRejected() {
        assertThatThrownBy(() -> jwtService.extractUsername("not.a.jwt")).isInstanceOf(JwtException.class);
        assertThat(jwtService.isTokenValid("not.a.jwt", alice)).isFalse();
    }

    @Test
    @DisplayName("unsigned (alg=none) token is rejected")
    void unsignedTokenRejected() {
        String unsigned = Jwts.builder().subject("alice").issuer(ISSUER).compact();

        assertThatThrownBy(() -> jwtService.extractUsername(unsigned)).isInstanceOf(JwtException.class);
    }

    @Test
    @DisplayName("disabled user is never valid even with a good token")
    void disabledUserInvalid() {
        String token = jwtService.generateToken(alice);
        AppUserDetails disabled = org.mockito.Mockito.mock(AppUserDetails.class);
        org.mockito.Mockito.when(disabled.isEnabled()).thenReturn(false);

        assertThat(jwtService.isTokenValid(token, disabled)).isFalse();
    }

    @Test
    @DisplayName("secret shorter than 256 bits is refused at startup")
    void shortSecretRefused() {
        String shortSecret = randomBase64Secret(16);

        assertThatThrownBy(() -> new JwtService(shortSecret, 15, ISSUER))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 32 bytes");
    }

    @Test
    @DisplayName("non-Base64 secret is refused at startup")
    void invalidBase64Refused() {
        assertThatThrownBy(() -> new JwtService("***not base64***", 15, ISSUER))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("non-positive expiration is refused at startup")
    void invalidExpirationRefused() {
        assertThatThrownBy(() -> new JwtService(secret, 0, ISSUER))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("positive");
    }

    @Test
    @DisplayName("expiration seconds reflect the configured minutes")
    void expirationSeconds() {
        assertThat(jwtService.getExpirationSeconds()).isEqualTo(900);
    }

    private static String randomBase64Secret(int bytes) {
        byte[] random = new byte[bytes];
        new SecureRandom().nextBytes(random);
        return Base64.getEncoder().encodeToString(random);
    }
}
