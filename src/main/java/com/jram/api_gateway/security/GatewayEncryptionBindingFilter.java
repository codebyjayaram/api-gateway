package com.jram.api_gateway.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.jayaram.wealthtracker.encryption.EncryptionProtocol;
import com.jayaram.wealthtracker.encryption.EncryptionSettings;
import com.jayaram.wealthtracker.encryption.RequestIdValidator;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingResponseWrapper;

/**
 * The gateway validates browser request binding and forwards ciphertext without
 * decrypting it. It also wraps gateway-generated JSON errors so a browser sees
 * the same encrypted response contract as it does from a downstream service.
 */
public final class GatewayEncryptionBindingFilter extends OncePerRequestFilter {

    private final EncryptionSettings settings;
    private final ObjectMapper objectMapper;

    public GatewayEncryptionBindingFilter(EncryptionSettings settings, ObjectMapper objectMapper) {
        this.settings = settings;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!settings.enabled()) {
            return true;
        }
        String path = request.getRequestURI() == null ? "" : request.getRequestURI();
        return "OPTIONS".equalsIgnoreCase(request.getMethod())
                || path.startsWith("/actuator/")
                || path.equals("/actuator")
                || path.startsWith("/swagger-ui/")
                || path.equals("/swagger-ui.html")
                || path.startsWith("/v3/api-docs/")
                || path.equals("/error")
                || path.endsWith("/documents/expense/pdf")
                || (request.getContentType() != null && request.getContentType().toLowerCase().startsWith("multipart/form-data"));
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String requestId = request.getHeader(EncryptionProtocol.AUTH_REQUEST_ID_HEADER);
        if (!RequestIdValidator.isValid(requestId)) {
            writePlainProtocolError(response, HttpServletResponse.SC_BAD_REQUEST,
                    "A valid X-Auth-Request-Id is required");
            return;
        }
        if (hasRequestBody(request)) {
            if (!isJsonContentType(request.getContentType())) {
                writePlainProtocolError(response, HttpServletResponse.SC_UNSUPPORTED_MEDIA_TYPE,
                        "Encrypted requests must use application/json");
                return;
            }
            if (!EncryptionProtocol.AES_256_GCM.equals(request.getHeader(EncryptionProtocol.CONTENT_ENCRYPTION_HEADER))) {
                writePlainProtocolError(response, HttpServletResponse.SC_BAD_REQUEST,
                        "Encrypted JSON payload is required");
                return;
            }
        }

        ContentCachingResponseWrapper cachedResponse = new ContentCachingResponseWrapper(response);
        try {
            filterChain.doFilter(new GatewayEdgeRequestWrapper(request), cachedResponse);
        } finally {
            encryptAndCommit(cachedResponse, requestId);
        }
    }

    private void encryptAndCommit(ContentCachingResponseWrapper response, String requestId) throws IOException {
        try {
            response.setHeader(EncryptionProtocol.AUTH_REQUEST_ID_HEADER, requestId);
            byte[] body = response.getContentAsByteArray();
            if (shouldEncryptResponse(response, body)) {
                ObjectNode envelope = objectMapper.createObjectNode();
                envelope.put("authRequestId", requestId);
                envelope.set("resultData", parseBody(body));

                byte[] encrypted = settings.crypto().encrypt(
                                objectMapper.writeValueAsBytes(envelope), requestId)
                        .getBytes(StandardCharsets.US_ASCII);
                response.resetBuffer();
                response.setContentType(MediaType.TEXT_PLAIN_VALUE);
                response.setCharacterEncoding(StandardCharsets.UTF_8.name());
                response.setHeader(EncryptionProtocol.CONTENT_ENCRYPTION_HEADER, EncryptionProtocol.AES_256_GCM);
                response.setContentLength(encrypted.length);
                response.getOutputStream().write(encrypted);
            }
        } finally {
            response.copyBodyToResponse();
        }
    }

    private boolean shouldEncryptResponse(ContentCachingResponseWrapper response, byte[] body) {
        if (EncryptionProtocol.AES_256_GCM.equals(response.getHeader(EncryptionProtocol.CONTENT_ENCRYPTION_HEADER))) {
            return false;
        }
        int status = response.getStatus();
        if (status == HttpServletResponse.SC_NO_CONTENT
                || status == HttpServletResponse.SC_RESET_CONTENT
                || status == HttpServletResponse.SC_NOT_MODIFIED) {
            return false;
        }
        return body.length > 0 && (isJsonContentType(response.getContentType()) || status >= 400);
    }

    private JsonNode parseBody(byte[] body) {
        try {
            JsonNode parsed = objectMapper.readTree(body);
            return parsed != null ? parsed : NullNode.getInstance();
        } catch (IOException ex) {
            ObjectNode fallback = objectMapper.createObjectNode();
            fallback.put("message", "Request failed");
            return fallback;
        }
    }

    private void writePlainProtocolError(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        ObjectNode error = objectMapper.createObjectNode();
        error.put("status", status);
        error.put("message", message);
        objectMapper.writeValue(response.getOutputStream(), error);
    }

    private boolean hasRequestBody(HttpServletRequest request) {
        return request.getContentLengthLong() > 0
                || "chunked".equalsIgnoreCase(request.getHeader("Transfer-Encoding"));
    }

    private boolean isJsonContentType(String contentType) {
        if (contentType == null) {
            return false;
        }
        String normalized = contentType.toLowerCase(Locale.ROOT);
        return normalized.startsWith(MediaType.APPLICATION_JSON_VALUE) || normalized.contains("+json");
    }

    private static final class GatewayEdgeRequestWrapper extends HttpServletRequestWrapper {

        private GatewayEdgeRequestWrapper(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getHeader(String name) {
            if (EncryptionProtocol.GATEWAY_EDGE_HEADER.equalsIgnoreCase(name)) {
                return EncryptionProtocol.EDGE_VALUE;
            }
            return super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if (EncryptionProtocol.GATEWAY_EDGE_HEADER.equalsIgnoreCase(name)) {
                return Collections.enumeration(List.of(EncryptionProtocol.EDGE_VALUE));
            }
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            Set<String> names = new LinkedHashSet<>();
            Enumeration<String> originalNames = super.getHeaderNames();
            while (originalNames.hasMoreElements()) {
                String name = originalNames.nextElement();
                if (!EncryptionProtocol.GATEWAY_EDGE_HEADER.equalsIgnoreCase(name)) {
                    names.add(name);
                }
            }
            names.add(EncryptionProtocol.GATEWAY_EDGE_HEADER);
            return Collections.enumeration(new ArrayList<>(names));
        }
    }
}
