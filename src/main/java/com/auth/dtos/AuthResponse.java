package com.auth.dtos;

import lombok.*;

@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@ToString
public class AuthResponse {
    private String name;
    private String email;
    private String accessToken;
    private String refreshToken;
    private Boolean isVerified;
    private String role;
    private Boolean success;
    private String message;
}
