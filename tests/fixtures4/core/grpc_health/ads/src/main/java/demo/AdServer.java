package demo;

import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.protobuf.services.HealthStatusManager;

public final class AdServer {
  private Server server;
  private HealthStatusManager healthMgr;

  private void start() throws Exception {
    healthMgr = new HealthStatusManager();
    server = ServerBuilder.forPort(9555)
        .addService(new AdServiceImpl())
        .addService(healthMgr.getHealthService())
        .build()
        .start();
  }

  private static class AdServiceImpl extends AdServiceGrpc.AdServiceImplBase {
    public void getAds(AdRequest req, StreamObserver<AdResponse> obs) {
      obs.onCompleted();
    }
  }
}
