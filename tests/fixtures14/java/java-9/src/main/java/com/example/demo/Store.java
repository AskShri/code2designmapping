package com.example.demo;
import java.util.List;
public interface Store<T> {
    List<T> findAll();
    T save(T t);
}
