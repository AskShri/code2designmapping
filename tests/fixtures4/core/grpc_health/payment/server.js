const grpc = require('@grpc/grpc-js');
const { Pool } = require('pg');
const pool = new Pool();

function charge(call, callback) {
  pool.query('INSERT INTO payments (amount) VALUES ($1)', [call.request.amount])
    .then(() => callback(null, { id: '1' }));
}

function check(call, callback) {
  callback(null, { status: 'SERVING' });
}

const server = new grpc.Server();
server.addService(pkg.PaymentService.service, { charge: charge });
server.addService(healthPkg.Health.service, { check: check });
server.bindAsync('0.0.0.0:50051', grpc.ServerCredentials.createInsecure(), () => server.start());
