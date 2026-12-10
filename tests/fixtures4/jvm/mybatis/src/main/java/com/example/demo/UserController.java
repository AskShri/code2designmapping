package com.example.demo;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
  private final UserMapper userMapper;
  private final OrderMapper orderMapper;

  public UserController(UserMapper userMapper, OrderMapper orderMapper) {
    this.userMapper = userMapper;
    this.orderMapper = orderMapper;
  }

  @GetMapping("/users/{id}")
  public String get(@PathVariable long id) {
    return userMapper.findById(id);
  }

  @PostMapping("/users")
  public void create(@RequestBody String email) {
    userMapper.insert(email);
  }

  @GetMapping("/orders")
  public List<String> orders() {
    return orderMapper.findAll();
  }
}
