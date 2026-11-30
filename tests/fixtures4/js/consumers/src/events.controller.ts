import { Controller } from '@nestjs/common';
import { MessagePattern, EventPattern, Payload } from '@nestjs/microservices';
import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';
import axios from 'axios';

@Controller()
export class EventsController {
  @MessagePattern('items.get')
  async getItem(@Payload() data: any) {
    return axios.get('https://inventory.example.com/items');
  }

  @EventPattern('order.created')
  async onOrder(@Payload() data: any) {
    await axios.post('https://ledger.example.com/entries', data);
  }
}

@WebSocketGateway()
export class ChatGateway {
  @SubscribeMessage('typing')
  async onTyping(client: any, data: any) {
    await axios.post('https://presence.example.com/typing', data);
  }
}
