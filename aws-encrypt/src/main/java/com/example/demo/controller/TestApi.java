package com.example.demo.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.example.demo.service.v1.KmsCryptoService;

@RestController
@RequestMapping("/api")
public class TestApi {
    private final KmsCryptoService service = new KmsCryptoService();

    private final String KEY_ARN = "arn:aws:kms:ap-southeast-1:144855801642:key/7a98708b-4258-4fd6-b7ec-8ec497d4b130";
    
    @GetMapping("/{text}")
    public String test(@PathVariable String text){
        return text;
    }

    @GetMapping("/encrypt")
    public String encrypt(@RequestParam String text) throws Exception {
        return service.encrypt(text, KEY_ARN);
    }

    @GetMapping("/decrypt")
    public String decrypt(@RequestParam String payload) throws Exception {
        return service.decrypt(payload);
    }
}
