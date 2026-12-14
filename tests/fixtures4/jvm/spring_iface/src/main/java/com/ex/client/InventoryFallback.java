package com.ex.client;

import org.springframework.stereotype.Component;

@Component
public class InventoryFallback implements InventoryClient {
    @Override
    public int stock(String sku) { return 0; }
}
