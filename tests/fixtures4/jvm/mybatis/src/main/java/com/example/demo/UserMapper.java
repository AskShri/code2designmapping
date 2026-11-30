package com.example.demo;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface UserMapper {
  @Select("SELECT id, email FROM users WHERE id = #{id}")
  String findById(long id);

  @Insert("INSERT INTO users (email) VALUES (#{email})")
  void insert(String email);
}
