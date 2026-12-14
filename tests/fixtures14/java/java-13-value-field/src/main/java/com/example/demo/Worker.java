package com.example.demo;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import org.springframework.beans.factory.annotation.Value;

public class Worker {
    private final ManagedChannel channel;
    private final String redisHost = System.getenv("REDIS_HOST");

    public Worker(@Value("${billing.target}") String target) {
        this.channel = ManagedChannelBuilder.forTarget(target).build();
    }
}
