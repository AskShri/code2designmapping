package com.acme.shop.client;

import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import org.springframework.stereotype.Component;

@Component
public class InventoryClient {
    private final ManagedChannel channel;

    public InventoryClient() {
        String host = System.getenv().getOrDefault("INVENTORY_HOST", "localhost");
        int port = Integer.parseInt(System.getenv().getOrDefault("INVENTORY_PORT", "9090"));
        this.channel = ManagedChannelBuilder.forAddress(host, port).usePlaintext().build();
    }

    public int stock(String sku) {
        return 0;
    }
}
