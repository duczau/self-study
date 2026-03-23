package com.example.demo.service;

import org.springframework.boot.CommandLineRunner;
import org.springframework.core.env.AbstractEnvironment;
import org.springframework.core.env.EnumerablePropertySource;
import org.springframework.core.env.Environment;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.stream.StreamSupport;

@Component
public class ConfigPrinter implements CommandLineRunner {

    private final Environment env;

    public ConfigPrinter(Environment env) {
        this.env = env;
    }

    @Override
    public void run(String... args) {
        System.out.println("=================================================");
        System.out.println("Active profiles: " + Arrays.toString(env.getActiveProfiles()));
        System.out.println("=================================================");

        MutablePropertySources sources = ((AbstractEnvironment) env).getPropertySources();

        StreamSupport.stream(sources.spliterator(), false)
                .filter(ps -> ps instanceof EnumerablePropertySource)
                .map(ps -> (EnumerablePropertySource<?>) ps)
                .filter(ps -> ps.getName().contains("application"))
                .forEach(ps -> {
                    System.out.println("\n--- Source: " + ps.getName() + " ---");
                    Arrays.stream(ps.getPropertyNames())
                            .sorted()
                            .forEach(key -> {
                                try {
                                    // System.out.println(key + " = " + env.getProperty(key));
                                    System.out.println(key + " = " + ps.getProperty(key));
                                } catch (Exception e) {
                                    System.out.println(key + " = [ERROR reading value]");
                                }
                            });
                });

        System.out.println("=================================================");
    }
}