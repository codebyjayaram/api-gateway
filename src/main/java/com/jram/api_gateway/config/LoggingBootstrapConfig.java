package com.jram.api_gateway.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;

import jakarta.annotation.PostConstruct;
import org.apache.logging.log4j.ThreadContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
public class LoggingBootstrapConfig {

    private static final Logger log = LoggerFactory.getLogger(LoggingBootstrapConfig.class);
    private static final AtomicBoolean READY_LOGGED = new AtomicBoolean(false);

    private final Environment environment;

    @Value("${logging.file.path:${LOG_PATH:${LOG_BASE_PATH:./logs}}}")
    private String basePath;

    public LoggingBootstrapConfig(Environment environment) {
        this.environment = environment;
    }

    @PostConstruct
    public void prepareLogging() throws IOException {
        String serviceName = environment.getProperty("spring.application.name", "api-gateway");
        Path serviceRoot = Path.of(basePath, serviceName);
        Files.createDirectories(serviceRoot.resolve("info"));
        Files.createDirectories(serviceRoot.resolve("error"));
        ThreadContext.put("serviceName", serviceName);
    }

    @EventListener(ApplicationReadyEvent.class)
    public void logStartup() {
        if (READY_LOGGED.compareAndSet(false, true)) {
            log.info("Application started successfully");
        }
    }
}
