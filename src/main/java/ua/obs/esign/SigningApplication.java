package ua.obs.esign;

import java.time.Clock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.context.annotation.Bean;
import org.springframework.scheduling.annotation.EnableScheduling;
import ua.obs.tls.HybridTls;

@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class SigningApplication {
    @Bean public Clock signingClock() { return Clock.systemUTC(); }
    public static void main(String[] args) {
        HybridTls.require();
        SpringApplication.run(SigningApplication.class, args);
    }
}
