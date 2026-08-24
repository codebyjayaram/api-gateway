package com.jram.api_gateway.security;

import com.jram.api_gateway.exception.JwtAuthenticationException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.SignatureException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private final JwtUtil jwtUtil;

    public JwtAuthenticationFilter(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/authservice/api/auth/")
                || path.startsWith("/actuator/")
                || path.startsWith("/swagger-ui/")
                || path.equals("/swagger-ui.html")
                || path.startsWith("/v3/api-docs/")
                || path.equals("/error");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        log.info("Incoming Request : {} {}", request.getMethod(), request.getRequestURI());

        String authHeader = request.getHeader("Authorization");
        if (!StringUtils.hasText(authHeader)) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Missing Authorization Header");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token");
        }

        if (!authHeader.startsWith("Bearer ")) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Malformed Authorization Header");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token");
        }

        String token = authHeader.substring(7);
        log.info("Authorization Header Found");
        log.info("JWT Validation Started");

        try {
            Claims claims = jwtUtil.parseClaims(token);
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(claims.getSubject(), null, List.of());
                authentication.setDetails(new org.springframework.security.web.authentication.WebAuthenticationDetailsSource()
                        .buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
            log.info("JWT Validation Successful");
            log.info("Forwarding Request");
            filterChain.doFilter(request, response);
        } catch (ExpiredJwtException ex) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Expired JWT");
            log.warn("Returning 401 Unauthorized");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token", ex);
        } catch (MalformedJwtException ex) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Malformed JWT");
            log.warn("Returning 401 Unauthorized");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token", ex);
        } catch (SignatureException ex) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Invalid Signature");
            log.warn("Returning 401 Unauthorized");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token", ex);
        } catch (UnsupportedJwtException ex) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Unsupported JWT");
            log.warn("Returning 401 Unauthorized");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token", ex);
        } catch (IllegalArgumentException ex) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : Illegal Argument");
            log.warn("Returning 401 Unauthorized");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token", ex);
        } catch (Exception ex) {
            log.warn("JWT Validation Failed");
            log.warn("Reason : {}", ex.getClass().getSimpleName());
            log.warn("Returning 401 Unauthorized");
            throw new JwtAuthenticationException("Invalid or Expired JWT Token", ex);
        }
    }
}
