package ua.obs.esign.web;

import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import ua.obs.esign.domain.SigningProblem;

@RestControllerAdvice
public class SigningExceptionHandler {
    @ExceptionHandler(SigningProblem.class) ResponseEntity<Map<String,String>> problem(SigningProblem e) { return error(e.httpStatus(),e.code()); }
    @ExceptionHandler({org.springframework.http.converter.HttpMessageNotReadableException.class,
            org.springframework.web.method.annotation.MethodArgumentTypeMismatchException.class,
            org.springframework.web.bind.MissingRequestHeaderException.class,
            org.springframework.web.bind.MethodArgumentNotValidException.class})
    ResponseEntity<Map<String,String>> invalid(Exception e) { return error(400,"INVALID_REQUEST"); }
    @ExceptionHandler(org.springframework.dao.DataIntegrityViolationException.class) ResponseEntity<Map<String,String>> conflict(Exception e) { return error(409,"CONCURRENT_CHANGE"); }
    @ExceptionHandler(Exception.class) ResponseEntity<Map<String,String>> unexpected(Exception e) { return error(500,"INTERNAL_ERROR"); }
    private ResponseEntity<Map<String,String>> error(int status,String code) { return ResponseEntity.status(status).header("Cache-Control","no-store").body(Map.of("code",code)); }
}
