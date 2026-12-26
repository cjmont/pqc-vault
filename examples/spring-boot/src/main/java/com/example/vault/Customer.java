package com.example.vault;

import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class Customer {
    @Id
    @GeneratedValue
    private Long id;

    private String name;

    // Stored encrypted: the column holds the text plus 1155 bytes.
    @Convert(converter = SealedStringConverter.class)
    @Column(length = 4096)
    private String iban;

    // Sealed by CustomerNotes, which binds it to this row.
    @Column(length = 8192)
    private byte[] sealedNote;

    protected Customer() {
    }

    public Customer(String name, String iban) {
        this.name = name;
        this.iban = iban;
    }

    public Long getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getIban() {
        return iban;
    }

    public byte[] getSealedNote() {
        return sealedNote;
    }

    public void setSealedNote(byte[] sealedNote) {
        this.sealedNote = sealedNote;
    }
}
