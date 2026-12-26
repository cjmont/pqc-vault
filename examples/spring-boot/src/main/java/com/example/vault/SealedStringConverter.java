package com.example.vault;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;

@Converter
public class SealedStringConverter implements AttributeConverter<String, byte[]> {
    private final RecordCipher cipher;

    public SealedStringConverter(RecordCipher cipher) {
        this.cipher = cipher;
    }

    @Override
    public byte[] convertToDatabaseColumn(String value) {
        return value == null ? null : cipher.seal(value, null);
    }

    @Override
    public String convertToEntityAttribute(byte[] column) {
        return column == null ? null : cipher.open(column, null);
    }
}
