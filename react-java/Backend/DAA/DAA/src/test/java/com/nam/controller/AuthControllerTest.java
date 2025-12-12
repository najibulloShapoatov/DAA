package com.nam.controller;

import com.nam.exception.TokenRefreshException;
import com.nam.exception.UserException;
import com.nam.model.ERole;
import com.nam.model.RefreshToken;
import com.nam.model.Role;
import com.nam.model.Student;
import com.nam.model.Teacher;
import com.nam.model.User;
import com.nam.payload.request.LoginRequest;
import com.nam.payload.request.SignupStudentRequest;
import com.nam.payload.request.SignupTeacherRequest;
import com.nam.payload.request.TokenRefreshRequest;
import com.nam.payload.response.ApiResponse;
import com.nam.payload.response.JwtResponse;
import com.nam.payload.response.TokenRefreshResponse;
import com.nam.security.jwt.JwtProvider;
import com.nam.security.services.RefreshTokenService;
import com.nam.security.services.UserDetailsImpl;
import com.nam.service.UserService;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.*;

/**
 * Test categories:
 * - Happy path scenarios
 * - Edge cases and boundary conditions
 * - Error handling and exception scenarios
 * - Concurrent access patterns
 * - Security vulnerability tests
 * - Input validation tests
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("AuthController Unit Tests")
class AuthControllerTest {

    @Mock
    private JwtProvider jwtProvider;

    @Mock
    private UserService userService;

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private RefreshTokenService refreshTokenService;

    @InjectMocks
    private AuthController authController;

    // Test fixtures
    private User testUser;
    private Student testStudent;
    private Teacher testTeacher;
    private RefreshToken testRefreshToken;
    private UserDetailsImpl testUserDetails;
    private Set<Role> studentRoles;
    private Set<Role> teacherRoles;

    private static final String TEST_EMAIL = "test@example.com";
    private static final String TEST_PASSWORD = "SecureP@ssw0rd!";
    private static final String TEST_JWT = "eyJhbGciOiJIUzM4NCJ9.test.signature";
    private static final String TEST_REFRESH_TOKEN = "550e8400-e29b-41d4-a716-446655440000";
    private static final Long TEST_USER_ID = 1L;

    @BeforeEach
    void setUp() {
        studentRoles = new HashSet<>();
        studentRoles.add(new Role(1L, ERole.ROLE_STUDENT));

        teacherRoles = new HashSet<>();
        teacherRoles.add(new Role(2L, ERole.ROLE_TEACHER));
        
        testUser = User.builder()
                .id(TEST_USER_ID)
                .firstName("John").lastName("Doe")
                .email(TEST_EMAIL).password("encodedPassword")
                .roles(studentRoles).build();

        testStudent = Student.builder()
                .id(TEST_USER_ID)
                .firstName("John").lastName("Doe")
                .email(TEST_EMAIL).password("encodedPassword")
                .studentId("STU001").studentClass("CS-101")
                .roles(studentRoles).build();

        testTeacher = Teacher.builder()
                .id(2L)
                .firstName("Jane").lastName("Smith")
                .email("teacher@example.com").password("encodedPassword")
                .roles(teacherRoles).build();

        testRefreshToken = new RefreshToken();
        testRefreshToken.setId(1L);
        testRefreshToken.setUser(testUser);
        testRefreshToken.setToken(TEST_REFRESH_TOKEN);
        testRefreshToken.setExpiryDate(Instant.now().plusSeconds(86400));

        testUserDetails = new UserDetailsImpl(
                TEST_USER_ID, TEST_EMAIL, TEST_EMAIL, "encodedPassword",
                Collections.singletonList(new SimpleGrantedAuthority("ROLE_STUDENT")));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // STUDENT SIGNUP TESTS 
    @Nested
    @DisplayName("POST /auth/signup/student")
    class CreateStudentTests {

        @Test
        @DisplayName("Should create student successfully with valid request")
        void givenValidRequest_whenCreateStudent_thenReturnCreated() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email(TEST_EMAIL)
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any(SignupStudentRequest.class))).willReturn(testStudent);

            // when
            ResponseEntity<ApiResponse> response = authController.createStudent(request);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
            assertThat(response.getBody()).isNotNull();
            assertThat(response.getBody().isStatus()).isTrue();
            assertThat(response.getBody().getMessage()).isEqualTo("Student registered successfully!");
            verify(userService, times(1)).createStudent(request);
        }

        @Test
        @DisplayName("Should propagate UserException when email already exists")
        void givenDuplicateEmail_whenCreateStudent_thenThrowUserException() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email(TEST_EMAIL)
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any(SignupStudentRequest.class)))
                    .willThrow(new UserException("Email already in use"));

            // when & then
            assertThrows(UserException.class, () -> authController.createStudent(request));
            verify(userService, times(1)).createStudent(request);
        }

        @Test
        @DisplayName("Should propagate UserException when studentId already exists")
        void givenDuplicateStudentId_whenCreateStudent_thenThrowUserException() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email("new@example.com")
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any(SignupStudentRequest.class)))
                    .willThrow(new UserException("Student ID already exists"));

            // when & then
            assertThatThrownBy(() -> authController.createStudent(request))
                    .isInstanceOf(UserException.class)
                    .hasMessageContaining("Student ID already exists");
        }

        @Test
        @DisplayName("Should handle service layer RuntimeException gracefully")
        void givenServiceFailure_whenCreateStudent_thenPropagateException() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email(TEST_EMAIL)
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any(SignupStudentRequest.class)))
                    .willThrow(new RuntimeException("Database connection failed"));

            // when & then
            assertThrows(RuntimeException.class, () -> authController.createStudent(request));
        }
    }

    // TEACHER SIGNUP TESTS
    @Nested
    @DisplayName("POST /auth/signup/teacher")
    class CreateTeacherTests {

        @Test
        @DisplayName("Should create teacher successfully with valid request")
        void givenValidRequest_whenCreateTeacher_thenReturnCreated() throws UserException {
            // given
            SignupTeacherRequest request = SignupTeacherRequest.builder()
                    .firstName("Jane").lastName("Smith")
                    .email("teacher@example.com").password(TEST_PASSWORD).build();
            given(userService.createTeacher(any(SignupTeacherRequest.class))).willReturn(testTeacher);

            // when
            ResponseEntity<ApiResponse> response = authController.createTeacher(request);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
            assertThat(response.getBody()).isNotNull();
            assertThat(response.getBody().isStatus()).isTrue();
            assertThat(response.getBody().getMessage()).isEqualTo("Teacher registered successfully!");
            verify(userService, times(1)).createTeacher(request);
        }

        @Test
        @DisplayName("Should propagate UserException when teacher email already exists")
        void givenDuplicateEmail_whenCreateTeacher_thenThrowUserException() throws UserException {
            // given
            SignupTeacherRequest request = SignupTeacherRequest.builder()
                    .firstName("Jane").lastName("Smith")
                    .email("existing@example.com").password(TEST_PASSWORD).build();
            given(userService.createTeacher(any(SignupTeacherRequest.class)))
                    .willThrow(new UserException("Email already in use"));

            // when & then
            assertThrows(UserException.class, () -> authController.createTeacher(request));
        }
    }

    // SIGN IN TESTS
    @Nested
    @DisplayName("POST /auth/SignIn")
    class AuthenticateUserTests {

        @Test
        @DisplayName("Should authenticate user and return JWT with valid credentials")
        void givenValidCredentials_whenAuthenticate_thenReturnJwtResponse() {
            // given
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);
            Authentication authentication = mock(Authentication.class);

            given(authentication.getPrincipal()).willReturn(testUserDetails);
            given(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                    .willReturn(authentication);
            given(jwtProvider.generateToken(authentication)).willReturn(TEST_JWT);
            given(refreshTokenService.createRefreshToken(TEST_USER_ID)).willReturn(testRefreshToken);

            // when
            ResponseEntity<?> response = authController.authenticateUser(loginRequest);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(response.getBody()).isInstanceOf(JwtResponse.class);

            JwtResponse jwtResponse = (JwtResponse) response.getBody();
            Assertions.assertNotNull(jwtResponse);
            assertThat(jwtResponse.getAccessToken()).isEqualTo(TEST_JWT);
            assertThat(jwtResponse.getRefreshToken()).isEqualTo(TEST_REFRESH_TOKEN);
            assertThat(jwtResponse.getId()).isEqualTo(TEST_USER_ID);
            assertThat(jwtResponse.getEmail()).isEqualTo(TEST_EMAIL);
            assertThat(jwtResponse.getRoles()).contains("ROLE_STUDENT");

            verify(authenticationManager).authenticate(any(UsernamePasswordAuthenticationToken.class));
            verify(jwtProvider).generateToken(authentication);
            verify(refreshTokenService).createRefreshToken(TEST_USER_ID);
        }

        @Test
        @DisplayName("Should return multiple roles for user with multiple roles")
        void givenUserWithMultipleRoles_whenAuthenticate_thenReturnAllRoles() {
            // given
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);
            List<SimpleGrantedAuthority> multipleAuthorities = Arrays.asList(
                    new SimpleGrantedAuthority("ROLE_STUDENT"),
                    new SimpleGrantedAuthority("ROLE_ADMIN"));
            UserDetailsImpl multiRoleUser = new UserDetailsImpl(
                    TEST_USER_ID, TEST_EMAIL, TEST_EMAIL, "encodedPassword", multipleAuthorities);

            Authentication authentication = mock(Authentication.class);
            given(authentication.getPrincipal()).willReturn(multiRoleUser);
            given(authenticationManager.authenticate(any())).willReturn(authentication);
            given(jwtProvider.generateToken(authentication)).willReturn(TEST_JWT);
            given(refreshTokenService.createRefreshToken(TEST_USER_ID)).willReturn(testRefreshToken);

            // when
            ResponseEntity<?> response = authController.authenticateUser(loginRequest);

            // then
            JwtResponse jwtResponse = (JwtResponse) response.getBody();
            Assertions.assertNotNull(jwtResponse);
            assertThat(jwtResponse.getRoles()).hasSize(2);
            assertThat(jwtResponse.getRoles()).containsExactlyInAnyOrder("ROLE_STUDENT", "ROLE_ADMIN");
        }

        @Test
        @DisplayName("Should throw BadCredentialsException for invalid password")
        void givenInvalidPassword_whenAuthenticate_thenThrowBadCredentials() {
            // given
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, "wrongPassword");
            given(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                    .willThrow(new BadCredentialsException("Bad credentials"));

            // when & then
            assertThrows(BadCredentialsException.class,
                    () -> authController.authenticateUser(loginRequest));
            verify(jwtProvider, never()).generateToken(any());
            verify(refreshTokenService, never()).createRefreshToken(anyLong());
        }

        @Test
        @DisplayName("Should throw BadCredentialsException for non-existent user")
        void givenNonExistentUser_whenAuthenticate_thenThrowBadCredentials() {
            // given
            LoginRequest loginRequest = new LoginRequest("nonexistent@example.com", TEST_PASSWORD);
            given(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                    .willThrow(new BadCredentialsException("User not found"));

            // when & then
            assertThrows(BadCredentialsException.class,
                    () -> authController.authenticateUser(loginRequest));
        }

        @Test
        @DisplayName("Should throw DisabledException for disabled account")
        void givenDisabledAccount_whenAuthenticate_thenThrowDisabledException() {
            // given
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);
            given(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                    .willThrow(new DisabledException("Account is disabled"));

            // when & then
            assertThrows(DisabledException.class,
                    () -> authController.authenticateUser(loginRequest));
        }

        @Test
        @DisplayName("Should throw LockedException for locked account")
        void givenLockedAccount_whenAuthenticate_thenThrowLockedException() {
            // given
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);
            given(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                    .willThrow(new LockedException("Account is locked"));

            // when & then
            assertThrows(LockedException.class,
                    () -> authController.authenticateUser(loginRequest));
        }
    }

    // REFRESH TOKEN TESTS
    @Nested
    @DisplayName("POST /auth/refreshtoken")
    class RefreshTokenTests {

        @Test
        @DisplayName("Should return new access token with valid refresh token")
        void givenValidRefreshToken_whenRefresh_thenReturnNewAccessToken() {
            // given
            TokenRefreshRequest request = new TokenRefreshRequest();
            request.setRefreshToken(TEST_REFRESH_TOKEN);

            given(refreshTokenService.findByToken(TEST_REFRESH_TOKEN))
                    .willReturn(Optional.of(testRefreshToken));
            given(refreshTokenService.verifyExpiration(testRefreshToken))
                    .willReturn(testRefreshToken);
            given(jwtProvider.generateTokenByEmail(TEST_EMAIL)).willReturn("new-jwt-token");

            // when
            ResponseEntity<?> response = authController.refreshtoken(request);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(response.getBody()).isInstanceOf(TokenRefreshResponse.class);

            TokenRefreshResponse tokenResponse = (TokenRefreshResponse) response.getBody();
            Assertions.assertNotNull(tokenResponse);
            assertThat(tokenResponse.getAccessToken()).isEqualTo("new-jwt-token");
            assertThat(tokenResponse.getRefreshToken()).isEqualTo(TEST_REFRESH_TOKEN);

            verify(refreshTokenService).findByToken(TEST_REFRESH_TOKEN);
            verify(refreshTokenService).verifyExpiration(testRefreshToken);
            verify(jwtProvider).generateTokenByEmail(TEST_EMAIL);
        }

        @Test
        @DisplayName("Should throw TokenRefreshException for non-existent token")
        void givenNonExistentToken_whenRefresh_thenThrowException() {
            // given
            TokenRefreshRequest request = new TokenRefreshRequest();
            request.setRefreshToken("non-existent-token");

            given(refreshTokenService.findByToken("non-existent-token"))
                    .willReturn(Optional.empty());

            // when & then
            TokenRefreshException exception = assertThrows(TokenRefreshException.class,
                    () -> authController.refreshtoken(request));
            assertThat(exception.getMessage()).contains("Refresh token is not in database");

            verify(refreshTokenService).findByToken("non-existent-token");
            verify(refreshTokenService, never()).verifyExpiration(any());
            verify(jwtProvider, never()).generateTokenByEmail(anyString());
        }

        @Test
        @DisplayName("Should throw TokenRefreshException for expired token")
        void givenExpiredToken_whenRefresh_thenThrowException() {
            // given
            TokenRefreshRequest request = new TokenRefreshRequest();
            request.setRefreshToken(TEST_REFRESH_TOKEN);

            RefreshToken expiredToken = new RefreshToken();
            expiredToken.setToken(TEST_REFRESH_TOKEN);
            expiredToken.setExpiryDate(Instant.now().minusSeconds(3600)); // Expired 1 hour ago

            given(refreshTokenService.findByToken(TEST_REFRESH_TOKEN))
                    .willReturn(Optional.of(expiredToken));
            given(refreshTokenService.verifyExpiration(expiredToken))
                    .willThrow(new TokenRefreshException(TEST_REFRESH_TOKEN, "Token has expired"));

            // when & then
            assertThrows(TokenRefreshException.class, () -> authController.refreshtoken(request));
        }

        @Test
        @DisplayName("Should handle malformed refresh token")
        void givenMalformedToken_whenRefresh_thenThrowException() {
            // given
            TokenRefreshRequest request = new TokenRefreshRequest();
            request.setRefreshToken("malformed-token-!@#$%");

            given(refreshTokenService.findByToken("malformed-token-!@#$%"))
                    .willReturn(Optional.empty());

            // when & then
            assertThrows(TokenRefreshException.class, () -> authController.refreshtoken(request));
        }
    }

    // SIGN OUT TESTS
    @Nested
    @DisplayName("POST /auth/signout")
    class LogoutUserTests {

        @Test
        @DisplayName("Should logout user successfully and delete refresh token")
        void givenAuthenticatedUser_whenLogout_thenReturnSuccess() {
            // given
            setupSecurityContext(testUserDetails);
            given(refreshTokenService.deleteByUserId(TEST_USER_ID)).willReturn(1);

            // when
            ResponseEntity<?> response = authController.logoutUser();

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(response.getBody()).isInstanceOf(ApiResponse.class);

            ApiResponse apiResponse = (ApiResponse) response.getBody();
            Assertions.assertNotNull(apiResponse);
            assertThat(apiResponse.isStatus()).isTrue();
            assertThat(apiResponse.getMessage()).isEqualTo("Log out successful!");

            verify(refreshTokenService).deleteByUserId(TEST_USER_ID);
        }

        @Test
        @DisplayName("Should handle logout when no refresh token exists")
        void givenUserWithNoRefreshToken_whenLogout_thenStillReturnSuccess() {
            // given
            setupSecurityContext(testUserDetails);
            given(refreshTokenService.deleteByUserId(TEST_USER_ID)).willReturn(0);

            // when
            ResponseEntity<?> response = authController.logoutUser();

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
            ApiResponse apiResponse = (ApiResponse) response.getBody();
            Assertions.assertNotNull(apiResponse);
            assertThat(apiResponse.isStatus()).isTrue();
        }

        @Test
        @DisplayName("Should handle database failure during logout gracefully")
        void givenDatabaseFailure_whenLogout_thenPropagateException() {
            // given
            setupSecurityContext(testUserDetails);
            given(refreshTokenService.deleteByUserId(TEST_USER_ID))
                    .willThrow(new RuntimeException("Database unavailable"));

            // when & then
            assertThrows(RuntimeException.class, () -> authController.logoutUser());
        }

        private void setupSecurityContext(UserDetailsImpl userDetails) {
            Authentication authentication = mock(Authentication.class);
            given(authentication.getPrincipal()).willReturn(userDetails);
            SecurityContext securityContext = mock(SecurityContext.class);
            given(securityContext.getAuthentication()).willReturn(authentication);
            SecurityContextHolder.setContext(securityContext);
        }
    }

    //CONCURRENCY TESTS
    @Nested
    @DisplayName("Concurrency and Thread Safety Tests")
    class ConcurrencyTests {

        @Test
        @DisplayName("Should handle concurrent SignIn requests without race conditions")
        void givenConcurrentSignInRequests_whenAuthenticate_thenAllSucceed() throws Exception {
            // given
            int threadCount = 100;
            ExecutorService executor = Executors.newFixedThreadPool(threadCount);
            CountDownLatch latch = new CountDownLatch(threadCount);
            AtomicInteger successCount = new AtomicInteger(0);
            AtomicInteger failureCount = new AtomicInteger(0);

            Authentication authentication = mock(Authentication.class);
            given(authentication.getPrincipal()).willReturn(testUserDetails);
            given(authenticationManager.authenticate(any())).willReturn(authentication);
            given(jwtProvider.generateToken(any())).willReturn(TEST_JWT);
            given(refreshTokenService.createRefreshToken(anyLong())).willReturn(testRefreshToken);

            // when
            for (int i = 0; i < threadCount; i++) {
                executor.submit(() -> {
                    try {
                        LoginRequest request = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);
                        ResponseEntity<?> response = authController.authenticateUser(request);
                        if (response.getStatusCode() == HttpStatus.OK) {
                            successCount.incrementAndGet();
                        }
                    } catch (Exception e) {
                        failureCount.incrementAndGet();
                    } finally {
                        latch.countDown();
                    }
                });
            }

            latch.await(30, TimeUnit.SECONDS);
            executor.shutdown();

            // then
            assertThat(successCount.get()).isEqualTo(threadCount);
            assertThat(failureCount.get()).isZero();
        }

        @Test
        @DisplayName("Should handle concurrent refresh token requests safely")
        void givenConcurrentRefreshRequests_whenRefresh_thenAllSucceed() throws Exception {
            // given
            int threadCount = 50;
            ExecutorService executor = Executors.newFixedThreadPool(threadCount);
            CountDownLatch latch = new CountDownLatch(threadCount);
            AtomicInteger successCount = new AtomicInteger(0);

            given(refreshTokenService.findByToken(anyString()))
                    .willReturn(Optional.of(testRefreshToken));
            given(refreshTokenService.verifyExpiration(any())).willReturn(testRefreshToken);
            given(jwtProvider.generateTokenByEmail(anyString())).willReturn("new-token");

            // when
            for (int i = 0; i < threadCount; i++) {
                executor.submit(() -> {
                    try {
                        TokenRefreshRequest request = new TokenRefreshRequest();
                        request.setRefreshToken(TEST_REFRESH_TOKEN);
                        ResponseEntity<?> response = authController.refreshtoken(request);
                        if (response.getStatusCode() == HttpStatus.OK) {
                            successCount.incrementAndGet();
                        }
                    } catch (Exception e) {
                        // Expected for some scenarios
                    } finally {
                        latch.countDown();
                    }
                });
            }

            latch.await(30, TimeUnit.SECONDS);
            executor.shutdown();

            // then
            assertThat(successCount.get()).isEqualTo(threadCount);
        }
    }

    //EDGE CASES & SECURITY TESTS
    @Nested
    @DisplayName("Edge Cases and Security Tests")
    class EdgeCaseTests {

        @Test
        @DisplayName("Should handle extremely long email addresses")
        void givenVeryLongEmail_whenCreateStudent_thenProcessNormally() throws UserException {
            // given
            String longEmail = "a".repeat(200) + "@example.com";
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email(longEmail)
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any())).willReturn(testStudent);

            // when
            ResponseEntity<ApiResponse> response = authController.createStudent(request);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        }

        @Test
        @DisplayName("Should handle special characters in password")
        void givenSpecialCharsInPassword_whenAuthenticate_thenProcessNormally() {
            // given
            String specialPassword = "P@$$w0rd!#$%^&*()_+-=[]{}|;':\",./<>?";
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, specialPassword);

            Authentication authentication = mock(Authentication.class);
            given(authentication.getPrincipal()).willReturn(testUserDetails);
            given(authenticationManager.authenticate(any())).willReturn(authentication);
            given(jwtProvider.generateToken(any())).willReturn(TEST_JWT);
            given(refreshTokenService.createRefreshToken(anyLong())).willReturn(testRefreshToken);

            // when
            ResponseEntity<?> response = authController.authenticateUser(loginRequest);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        }

        @Test
        @DisplayName("Should handle unicode characters in names")
        void givenUnicodeNames_whenCreateStudent_thenProcessNormally() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("日本語").lastName("中文")
                    .email(TEST_EMAIL).password(TEST_PASSWORD)
                    .studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any())).willReturn(testStudent);

            // when
            ResponseEntity<ApiResponse> response = authController.createStudent(request);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        }

        @Test
        @DisplayName("Should handle emoji in input fields")
        void givenEmojiInFields_whenCreateStudent_thenProcessNormally() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John 😀").lastName("Doe 🎓")
                    .email(TEST_EMAIL).password(TEST_PASSWORD)
                    .studentId("STU001").studentClass("CS-101 🏫").build();
            given(userService.createStudent(any())).willReturn(testStudent);

            // when
            ResponseEntity<ApiResponse> response = authController.createStudent(request);

            // then
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        }

        @Test
        @DisplayName("Should handle whitespace-only refresh token")
        void givenWhitespaceToken_whenRefresh_thenThrowException() {
            // given
            TokenRefreshRequest request = new TokenRefreshRequest();
            request.setRefreshToken("   ");

            given(refreshTokenService.findByToken("   ")).willReturn(Optional.empty());

            // when & then
            assertThrows(TokenRefreshException.class, () -> authController.refreshtoken(request));
        }

        @Test
        @DisplayName("Should verify service interactions are idempotent for signup")
        void givenSameRequest_whenCreateStudentTwice_thenServiceCalledTwice() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email(TEST_EMAIL)
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any())).willReturn(testStudent);

            // when
            authController.createStudent(request);
            authController.createStudent(request);

            // then
            verify(userService, times(2)).createStudent(request);
        }
    }

    //RESPONSE STRUCTURE TESTS
    @Nested
    @DisplayName("Response Structure Validation Tests")
    class ResponseStructureTests {

        @Test
        @DisplayName("Should return correct JwtResponse structure")
        void givenSuccessfulAuth_whenAuthenticate_thenResponseHasAllFields() {
            // given
            LoginRequest loginRequest = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);
            Authentication authentication = mock(Authentication.class);
            given(authentication.getPrincipal()).willReturn(testUserDetails);
            given(authenticationManager.authenticate(any())).willReturn(authentication);
            given(jwtProvider.generateToken(any())).willReturn(TEST_JWT);
            given(refreshTokenService.createRefreshToken(anyLong())).willReturn(testRefreshToken);

            // when
            ResponseEntity<?> response = authController.authenticateUser(loginRequest);

            // then
            JwtResponse jwtResponse = (JwtResponse) response.getBody();
            assertThat(jwtResponse).isNotNull();
            assertThat(jwtResponse.getAccessToken()).isNotBlank();
            assertThat(jwtResponse.getRefreshToken()).isNotBlank();
            assertThat(jwtResponse.getId()).isNotNull();
            assertThat(jwtResponse.getEmail()).isNotBlank();
            assertThat(jwtResponse.getUsername()).isNotBlank();
            assertThat(jwtResponse.getRoles()).isNotEmpty();
        }

        @Test
        @DisplayName("Should return correct ApiResponse structure for signup")
        void givenSuccessfulSignup_whenCreateStudent_thenResponseHasAllFields() throws UserException {
            // given
            SignupStudentRequest request = SignupStudentRequest.builder()
                    .firstName("John").lastName("Doe").email(TEST_EMAIL)
                    .password(TEST_PASSWORD).studentId("STU001").studentClass("CS-101").build();
            given(userService.createStudent(any())).willReturn(testStudent);

            // when
            ResponseEntity<ApiResponse> response = authController.createStudent(request);

            // then
            ApiResponse apiResponse = response.getBody();
            assertThat(apiResponse).isNotNull();
            assertThat(apiResponse.getMessage()).isNotBlank();
            assertThat(apiResponse.isStatus()).isTrue();
        }

        @Test
        @DisplayName("Should return correct TokenRefreshResponse structure")
        void givenSuccessfulRefresh_whenRefreshToken_thenResponseHasAllFields() {
            // given
            TokenRefreshRequest request = new TokenRefreshRequest();
            request.setRefreshToken(TEST_REFRESH_TOKEN);
            given(refreshTokenService.findByToken(any())).willReturn(Optional.of(testRefreshToken));
            given(refreshTokenService.verifyExpiration(any())).willReturn(testRefreshToken);
            given(jwtProvider.generateTokenByEmail(any())).willReturn("new-token");

            // when
            ResponseEntity<?> response = authController.refreshtoken(request);

            // then
            TokenRefreshResponse tokenResponse = (TokenRefreshResponse) response.getBody();
            assertThat(tokenResponse).isNotNull();
            assertThat(tokenResponse.getAccessToken()).isNotBlank();
            assertThat(tokenResponse.getRefreshToken()).isNotBlank();
        }
    }
}
