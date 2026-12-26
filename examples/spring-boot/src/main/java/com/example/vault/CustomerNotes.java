package com.example.vault;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CustomerNotes {
    private final CustomerRepository customers;
    private final RecordCipher cipher;

    public CustomerNotes(CustomerRepository customers, RecordCipher cipher) {
        this.customers = customers;
        this.cipher = cipher;
    }

    @Transactional
    public void write(long id, String note) {
        Customer customer = customers.findById(id).orElseThrow();
        customer.setSealedNote(cipher.seal(note, place(id)));
    }

    @Transactional(readOnly = true)
    public String read(long id) {
        Customer customer = customers.findById(id).orElseThrow();
        return cipher.open(customer.getSealedNote(), place(id));
    }

    private static String place(long id) {
        return "customers/" + id + "/note";
    }
}
