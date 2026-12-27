package ua.obs.esign.domain;

public final class SigningProblem extends RuntimeException {
    private final int httpStatus;
    private final String code;
    public SigningProblem(int httpStatus, String code) { super(code); this.httpStatus = httpStatus; this.code = code; }
    public int httpStatus() { return httpStatus; }
    public String code() { return code; }
}
