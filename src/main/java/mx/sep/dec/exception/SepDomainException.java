package mx.sep.dec.exception;

import org.springframework.http.HttpStatus;

/**
 * Aquí creo mi propia excepción controlada para distinguir los errores de negocio,
 * de esquema XSD y de seguridad con su código oficial SEP (rangos 101 a 599).
 */
public class SepDomainException extends RuntimeException {

    private final int codigoSep;
    private final HttpStatus httpStatus;
    private final String categoria;

    public SepDomainException(int codigoSep, HttpStatus httpStatus, String categoria, String mensaje) {
        super(mensaje);
        this.codigoSep = codigoSep;
        this.httpStatus = httpStatus;
        this.categoria = categoria;
    }

    public int getCodigoSep() {
        return codigoSep;
    }

    public HttpStatus getHttpStatus() {
        return httpStatus;
    }

    public String getCategoria() {
        return categoria;
    }
}
