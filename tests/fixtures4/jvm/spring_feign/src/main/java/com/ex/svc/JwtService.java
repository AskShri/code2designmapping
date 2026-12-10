package com.ex.svc;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {
    @Value("${app.jwt.secret}")
    private String jwtSecret;

    @Value("${stripe.api-key}") private String stripeKey;

    public JwtService(@Value("${db.password}") String pw) {}
}
