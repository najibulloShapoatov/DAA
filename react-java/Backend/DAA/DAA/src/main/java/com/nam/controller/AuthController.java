package com.nam.controller;

import com.nam.exception.TokenRefreshException;
import com.nam.exception.UserException;
import com.nam.model.RefreshToken;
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
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
@Slf4j
public class AuthController {

    private final JwtProvider jwtProvider;
    private final UserService userService;
    private final AuthenticationManager authenticationManager;
    private final RefreshTokenService refreshTokenService;

	@PostMapping("/signup/student")
	public ResponseEntity<ApiResponse> createStudent(@RequestBody SignupStudentRequest request) throws UserException {
		String requestId = requestId();
        log.info("[auth][signup/student] requestId={} email={} studentId={}",
                requestId, request.getEmail(), request.getStudentId());
        userService.createStudent(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.builder()
                .message("Student registered successfully!")
                .status(true)
                .build());
	}

	@PostMapping("/signup/teacher")
	public ResponseEntity<ApiResponse> createTeacher(@RequestBody SignupTeacherRequest request) throws UserException {
		String requestId = requestId();
        log.info("[auth][signup/teacher] requestId={} email={}", requestId, request.getEmail());
        userService.createTeacher(request);

        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.builder()
                .message("Teacher registered successfully!")
                .status(true)
                .build());
	}

	@PostMapping("/signin")
	public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest) {
		String requestId = requestId();
        log.info("[auth][signin] requestId={} email={} - authentication attempt", requestId, loginRequest.getEmail());

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(loginRequest.getEmail(), loginRequest.getPassword()));

        SecurityContextHolder.getContext().setAuthentication(authentication);
        UserDetailsImpl userDetails = (UserDetailsImpl) authentication.getPrincipal();
        String jwt = jwtProvider.generateToken(authentication);

        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        log.info("[auth][signin] requestId={} userId={} roles={}", requestId, userDetails.getId(), roles);

        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getId());

        return ResponseEntity.ok(
                new JwtResponse(
                        jwt,
                        refreshToken.getToken(),
                        userDetails.getId(),
                        userDetails.getUsername(),
                        userDetails.getEmail(),
                        roles
                )
        );
	}

	@PostMapping("/refreshtoken")
	public ResponseEntity<?> refreshtoken(@Valid @RequestBody TokenRefreshRequest request) {
		String requestRefreshToken = request.getRefreshToken();
		String requestId = requestId();
			log.info("[auth][refreshtoken] requestId={} tokenHash={}",
                    requestId, requestRefreshToken != null ? requestRefreshToken.hashCode() : null);

			RefreshToken refreshToken = refreshTokenService.findByToken(requestRefreshToken)
					.orElseThrow(() -> new TokenRefreshException(requestRefreshToken,
							"Refresh token is not in database!"));

			RefreshToken validRefreshToken = refreshTokenService.verifyExpiration(refreshToken);
			String newAccessToken = jwtProvider.generateTokenByEmail(validRefreshToken.getUser().getEmail());

			log.info("[auth][refreshtoken] requestId={} userId={} - issued new access token",
                    requestId, validRefreshToken.getUser().getId());

			return ResponseEntity.ok(new TokenRefreshResponse(newAccessToken, requestRefreshToken));
	}

	@PostMapping("/signout")
	public ResponseEntity<?> logoutUser() {
	        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
	        String requestId = requestId();

	        Long userId = ((UserDetailsImpl) authentication.getPrincipal()).getId();

	        log.info("[auth][signout] requestId={} userId={}", requestId, userId);
	        refreshTokenService.deleteByUserId(userId);

	        return ResponseEntity.ok().body(ApiResponse.builder()
                    .message("Log out successful!")
                    .status(true)
                    .build());
	}
    
    private String requestId(){
        String requestId = null;
        try {
            org.springframework.web.context.request.ServletRequestAttributes attrs =
                    (org.springframework.web.context.request.ServletRequestAttributes)
                            org.springframework.web.context.request.RequestContextHolder.getRequestAttributes();
            if (attrs != null && attrs.getRequest() != null) {
                String headerrequestId = attrs.getRequest().getHeader("X-Request-Id");
                if (headerrequestId != null && !headerrequestId.isBlank()) {
                    requestId = headerrequestId;
                }
            }
        } catch (Exception ignored) {
            // no-op, fall back to generated correlation id
        }

        if (requestId == null) {
            requestId = java.util.UUID.randomUUID().toString();
        }

        try {
            org.springframework.web.context.request.ServletRequestAttributes attrs =
                    (org.springframework.web.context.request.ServletRequestAttributes)
                            org.springframework.web.context.request.RequestContextHolder.getRequestAttributes();
            if (attrs != null && attrs.getResponse() != null) {
                attrs.getResponse().setHeader("X-Request-Id", requestId);
            }
        } catch (Exception ignored) {
            // Best-effort only; do not interfere with normal error handling.
        }
        return requestId;
    }

}