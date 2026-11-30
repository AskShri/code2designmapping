import { Server, Socket } from 'socket.io';
import axios from 'axios';

export function registerWebsocketEvents(server: any) {
  const io = new Server(server);
  io.on('connection', (socket: Socket) => {
    socket.on('notification received', async (data: any) => {
      await axios.post('https://notify.example.org/ack', data);
    });
    socket.on('disconnect', () => {});
  });
}
