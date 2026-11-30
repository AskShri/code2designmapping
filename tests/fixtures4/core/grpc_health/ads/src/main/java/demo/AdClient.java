package demo;

import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;

public class AdClient {
  public static void main(String[] args) {
    ManagedChannel channel = ManagedChannelBuilder.forAddress(System.getenv("AD_HOST"), 9555).usePlaintext().build();
    AdServiceGrpc.AdServiceBlockingStub stub = AdServiceGrpc.newBlockingStub(channel);
    stub.getAds(AdRequest.newBuilder().build());
  }
}
