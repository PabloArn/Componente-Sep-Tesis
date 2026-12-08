package mx.sep.dec.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import mx.sep.dec.dto.AutenticacionFeaRequest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Aquí hago pruebas de integración completas sobre mis endpoints REST
 * simulando peticiones reales como si las enviara una escuela desde Postman.
 */
@SpringBootTest
@AutoConfigureMockMvc
class DecCertificacionControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void debeResponderEstadoActivoConTraceId() throws Exception {
        mockMvc.perform(get("/api/v1/sep/dec/estado"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Trace-Id"))
                .andExpect(jsonPath("$.estatus").value("ACTIVO"));
    }

    @Test
    void debeAceptarXmlValidoYDevolverEstadoCero() throws Exception {
        byte[] xmlBytes = Files.readAllBytes(Path.of("src/test/resources/xml/dec_valido_v3.xml"));
        AutenticacionFeaRequest req = crearSolicitud(xmlBytes, "IALD917100");

        mockMvc.perform(post("/api/v1/sep/dec/autenticacion-fea")
                        .header("X-API-Key", "SEP-DEV-KEY-2026")
                        .header("X-IPES-Entidad", "31234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Trace-Id"))
                .andExpect(jsonPath("$.estadoAutenticacion").value(0))
                .andExpect(jsonPath("$.folioTransaccionFEA").isNotEmpty());
    }

    @Test
    void debeRechazarSiFaltaApiKeyConHttp401() throws Exception {
        byte[] xmlBytes = Files.readAllBytes(Path.of("src/test/resources/xml/dec_valido_v3.xml"));
        AutenticacionFeaRequest req = crearSolicitud(xmlBytes, "IALD917100");

        mockMvc.perform(post("/api/v1/sep/dec/autenticacion-fea")
                        .header("X-IPES-Entidad", "31234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.estadoAutenticacion").value(101));
    }

    @Test
    void debeBloquearAtaqueXxeEnEndpointConHttp400() throws Exception {
        byte[] xmlBytes = Files.readAllBytes(Path.of("src/test/resources/xml/dec_ataque_xxe.xml"));
        AutenticacionFeaRequest req = crearSolicitud(xmlBytes, "IALD999999");

        mockMvc.perform(post("/api/v1/sep/dec/autenticacion-fea")
                        .header("X-API-Key", "SEP-DEV-KEY-2026")
                        .header("X-IPES-Entidad", "31234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.estadoAutenticacion").value(201))
                .andExpect(jsonPath("$.categoria").value("SEGURIDAD_XML_XXE"));
    }

    @Test
    void debeRechazarErrorEnComplementariasConHttp422() throws Exception {
        byte[] xmlBytes = Files.readAllBytes(Path.of("src/test/resources/xml/dec_error_complementaria.xml"));
        AutenticacionFeaRequest req = crearSolicitud(xmlBytes, "IALD917100");

        mockMvc.perform(post("/api/v1/sep/dec/autenticacion-fea")
                        .header("X-API-Key", "SEP-DEV-KEY-2026")
                        .header("X-IPES-Entidad", "31234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.estadoAutenticacion").value(304));
    }

    @Test
    void debeRechazarHuellaSha256AlteradaConHttp400() throws Exception {
        byte[] xmlBytes = Files.readAllBytes(Path.of("src/test/resources/xml/dec_valido_v3.xml"));
        // Aquí mando intencionalmente un hash SHA-256 distinto para simular alteración en el camino
        String hashFalso = "0".repeat(64);
        AutenticacionFeaRequest req = new AutenticacionFeaRequest(
            "31234",
            "IALD917100",
            UUID.randomUUID().toString(),
            hashFalso,
            Base64.getEncoder().encodeToString(xmlBytes)
        );

        mockMvc.perform(post("/api/v1/sep/dec/autenticacion-fea")
                        .header("X-API-Key", "SEP-DEV-KEY-2026")
                        .header("X-IPES-Entidad", "31234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.estadoAutenticacion").value(204));
    }

    private AutenticacionFeaRequest crearSolicitud(byte[] xmlBytes, String folioControl) throws Exception {
        String sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(xmlBytes));
        String base64 = Base64.getEncoder().encodeToString(xmlBytes);
        return new AutenticacionFeaRequest(
            "31234",
            folioControl,
            UUID.randomUUID().toString(),
            sha256,
            base64
        );
    }
}
