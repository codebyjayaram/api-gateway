package com.jram.api_gateway.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.jayaram.wealthtracker.encryption.EncryptionSettings;
import com.jram.api_gateway.security.GatewayEncryptionBindingFilter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

@Configuration
public class EncryptionConfig {

    @Bean
    public FilterRegistrationBean<GatewayEncryptionBindingFilter> gatewayEncryptionBindingFilter(
            ObjectMapper objectMapper,
            @Value("${app.encryption.enabled:false}") boolean enabled,
            @Value("${app.encryption.key:}") String key
    ) {
        EncryptionSettings settings = EncryptionSettings.fromBase64Key(enabled, key);
        FilterRegistrationBean<GatewayEncryptionBindingFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new GatewayEncryptionBindingFilter(settings, objectMapper));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return registration;
    }
}
