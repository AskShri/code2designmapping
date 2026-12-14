package com.example.demo;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;

public class Worker {
    private final ManagedChannel channel;
    private final String redisHost = System.getenv("REDIS_HOST");

    public Worker(BillingProperties props) {
        String target = props.getBillingTarget();
        this.channel = ManagedChannelBuilder.forTarget(target).build();
    }
}
