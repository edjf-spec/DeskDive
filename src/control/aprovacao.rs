use std::{
    collections::HashSet,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose, Engine as _};
use ring::digest;
use ring::signature;

const CHAVE_ED: &str = include_str!("../../infoservice/aprovacao.pub");

pub fn modo_infoservice() -> bool {
    cfg!(feature = "infoservice")
}

pub fn hash_acao(valor: &serde_json::Value) -> String {
    let json_str = serde_json::to_string(valor).expect("Erro ao serializar JSON");
    let digest = digest::digest(&digest::SHA256, json_str.as_bytes());
    digest.as_ref().iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn verificar(
    codigo: &str,
    hash: &str,
    pc: &str,
    agora: u64,
    chave_pub: &[u8],
    usados: &mut HashSet<String>,
) -> Result<(), String> {
    let partes: Vec<&str> = codigo.split('.').collect();
    if partes.len() != 2 {
        return Err("formato inválido".to_string());
    }

    let payload_b64 = partes[0];
    let assinatura_b64 = partes[1];

    let payload_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| "payload inválido")?;

    let assinatura_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(assinatura_b64)
        .map_err(|_| "assinatura inválida")?;

    let public_key = signature::UnparsedPublicKey::new(&signature::ED25519, chave_pub);
    public_key
        .verify(payload_bytes.as_slice(), &assinatura_bytes)
        .map_err(|_| "assinatura inválida")?;

    let payload_str = String::from_utf8(payload_bytes.clone())
        .map_err(|_| "payload UTF-8 inválido")?;

    let payload: serde_json::Value = serde_json::from_str(&payload_str)
        .map_err(|_| "payload JSON inválido")?;

    if !payload.is_object() {
        return Err("payload JSON inválido".to_string());
    }

    let payload_obj = payload.as_object().unwrap();

    let h = payload_obj.get("h").and_then(|v| v.as_str()).unwrap_or("");
    if h != hash {
        return Err("hash diferente".to_string());
    }

    let pc_payload = payload_obj.get("pc").and_then(|v| v.as_str()).unwrap_or("");
    if pc_payload.to_lowercase() != pc.to_lowercase() {
        return Err("pc diferente".to_string());
    }

    let exp = payload_obj.get("exp").and_then(|v| v.as_u64()).unwrap_or(0);
    if exp <= agora {
        return Err("vencido".to_string());
    }

    if exp > agora + 660 {
        return Err("expirado".to_string());
    }

    let n = payload_obj.get("n").and_then(|v| v.as_str()).unwrap_or("");
    if n.is_empty() {
        return Err("nonce vazio".to_string());
    }

    if usados.contains(n) {
        return Err("nonce usado".to_string());
    }

    usados.insert(n.to_string());
    Ok(())
}

static LIBERADA: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

pub fn liberar_proxima() {
    let mut liberada = LIBERADA.lock().unwrap();
    *liberada = Some(std::time::Instant::now() + Duration::from_secs(5));
}

pub fn consumir_liberacao() -> bool {
    let v = LIBERADA.lock().unwrap().take();
    matches!(v, Some(i) if i > std::time::Instant::now())
}

/// #683: janela em primeiro plano na última captura do cliente (id do HWND). Tecla/texto só saem para ela.
static JANELA_ALVO: Mutex<Option<String>> = Mutex::new(None);

pub fn definir_janela_alvo(id: Option<String>) {
    *JANELA_ALVO.lock().unwrap() = id;
}

pub fn janela_alvo() -> Option<String> {
    JANELA_ALVO.lock().unwrap().clone()
}

/// #683: freio do usuário (Esc) gravado em disco: sobrevive a reinício do daemon.
pub fn arquivo_freio() -> std::path::PathBuf {
    arquivo_token().with_file_name("freio.ligado")
}
pub fn freio_ligar() {
    let c = arquivo_freio();
    if let Some(d) = c.parent() { let _ = std::fs::create_dir_all(d); }
    let _ = std::fs::write(c, b"1");
}
pub fn freio_ligado() -> bool {
    arquivo_freio().exists()
}
pub fn freio_desligar() {
    let _ = std::fs::remove_file(arquivo_freio());
}

/// #683: auditoria local, uma linha por tecla/texto: data, ação, janela (título | programa), resumo do texto.
pub fn auditar(acao: &str, janela: &str, resumo: &str) {
    use std::io::Write;
    if let Some(dir) = arquivo_token().parent() {
        let _ = std::fs::create_dir_all(dir);
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("auditoria.log")) {
            let agora = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let _ = writeln!(f, "{agora}\t{acao}\t{janela}\t{resumo}");
        }
    }
}

static USADOS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

pub fn verificar_e_liberar(codigo: &str, hash: &str) -> Result<(), String> {
    let chave_pub_bytes = {
        let trimmed = CHAVE_ED.trim();
        if trimmed == "TROCAR" {
            return Err("chave do Ed não configurada".to_string());
        }
        match general_purpose::STANDARD.decode(trimmed) {
            Ok(b) if b.len() == 32 => b,
            _ => return Err("chave do Ed não configurada".to_string()),
        }
    };

    let pc = std::env::var("COMPUTERNAME").unwrap_or_default();

    let agora = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut g = USADOS.lock().unwrap();
    // #683: códigos já usados gravados em disco (sobrevive a reinício do daemon).
    let arq_usados = arquivo_token().with_file_name("usados.txt");
    let usados = g.get_or_insert_with(|| {
        std::fs::read_to_string(&arq_usados)
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    });
    verificar(codigo, hash, &pc, agora, &chave_pub_bytes, usados)?;
    let mut lista: Vec<&str> = usados.iter().map(|s| s.as_str()).collect();
    lista.sort();
    if std::fs::write(&arq_usados, lista.join("\n")).is_err() {
        return Err("não consegui gravar o uso do OK".to_string());
    }

    liberar_proxima();
    Ok(())
}

pub fn arquivo_token() -> std::path::PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(d) => std::path::PathBuf::from(d).join("DeskDive").join("aprovacao.token"),
        None => std::env::temp_dir().join("deskdive-aprovacao.token"),
    }
}

pub fn guardar_token_em(caminho: &std::path::Path, texto: &str) -> std::io::Result<()> {
    if let Some(p) = caminho.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = caminho.with_extension("tmp");
    std::fs::write(&tmp, texto.trim())?;
    std::fs::rename(&tmp, caminho)
}

pub fn pegar_token_de(caminho: &std::path::Path) -> Option<String> {
    let t = std::fs::read_to_string(caminho).ok()?;
    let _ = std::fs::remove_file(caminho);
    let t = t.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

/// Ação travada: só libera com token válido para ESTE hash (lido e apagado do arquivo).
pub fn liberar_pelo_arquivo(caminho: &std::path::Path, hash: &str) -> Result<(), String> {
    let assinado = pegar_token_de(caminho).ok_or_else(|| "sem OK".to_string())?;
    verificar_e_liberar(&assinado, hash)?;
    if consumir_liberacao() {
        Ok(())
    } else {
        Err("liberação perdida".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ring::rand;
    use ring::signature::KeyPair;

    #[test]
    fn test_hash_acao() {
        assert_eq!(modo_infoservice(), cfg!(feature = "infoservice"));
        let valor = json!({"b":1,"a":2});
        let hash = hash_acao(&valor);
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_verificacao_valida() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "teste"})),
            "exp": now + 300,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC teste", now + 60, chave_pub, &mut usados).is_ok());
    }

    #[test]
    fn test_assinatura_trocada() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "teste"})),
            "exp": now + 300,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let mut signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();
        signature_bytes[0] ^= 0xFF;

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC teste", now + 60, chave_pub, &mut usados).is_err());
    }

    #[test]
    fn test_hash_diferente() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "outro"})),
            "exp": now + 300,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, "hasherrado", "PC teste", now + 60, chave_pub, &mut usados).is_err());
    }

    #[test]
    fn test_pc_diferente() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "teste"})),
            "exp": now + 300,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC diferente", now + 60, chave_pub, &mut usados).is_err());
    }

    #[test]
    fn test_vencido() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "teste"})),
            "exp": now - 300,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC teste", now + 60, chave_pub, &mut usados).is_err());
    }

    #[test]
    fn test_expirado() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "teste"})),
            "exp": now + 700,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC teste", now, chave_pub, &mut usados).is_err());
    }

    #[test]
    fn test_nonce_segunda_vez() {
        let rng = rand::SystemRandom::new();
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload = json!({
            "h": hash_acao(&json!({"acao": "teste"})),
            "exp": now + 300,
            "n": "nonce123",
            "pc": "PC teste"
        });

        let payload_str = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_str.as_bytes();

        let signature_bytes = key_pair.sign(payload_bytes).as_ref().to_vec();

        let codigo = format!(
            "{}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(payload_bytes),
            general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes)
        );

        let mut usados = HashSet::new();
        let chave_pub = key_pair.public_key().as_ref();

        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC teste", now + 60, chave_pub, &mut usados).is_ok());
        assert!(verificar(&codigo, &payload["h"].as_str().unwrap(), "PC teste", now + 60, chave_pub, &mut usados).is_err());
    }

    #[test]
    fn test_consumir_liberacao() {
        liberar_proxima();
        assert!(consumir_liberacao());
        assert!(!consumir_liberacao());
    }

    #[test]
    fn hash_retomar_fixo() {
        let h = hash_acao(&serde_json::json!({"retomar": "deskdive-infoservice"}));
        assert_eq!(h, "160d3f5cc09dfd16d5de966bdc6fa2846ea2de649d796576e09362646d7befa6");
    }

    #[test]
    fn janela_alvo_definida() {
        definir_janela_alvo(Some("0x1".into()));
        assert_eq!(janela_alvo(), Some("0x1".to_string()));
        definir_janela_alvo(None);
        assert_eq!(janela_alvo(), None);
    }

    #[test]
    fn test_guardar_e_pegar_token() {
        let caminho = std::env::temp_dir().join(format!("token_test_{}_guardar", std::process::id()));
        let texto = "token123";
        guardar_token_em(&caminho, texto).unwrap();
        assert!(caminho.exists());
        
        let lido = pegar_token_de(&caminho);
        assert_eq!(lido, Some(texto.to_string()));
        
        let segundo = pegar_token_de(&caminho);
        assert_eq!(segundo, None);
    }

    #[test]
    fn test_liberar_pelo_arquivo_sem_arquivo() {
        let caminho = std::env::temp_dir().join(format!("token_test_{}_liberar", std::process::id()));
        let resultado = liberar_pelo_arquivo(&caminho, "qualquer_hash");
        assert_eq!(resultado, Err("sem OK".to_string()));
    }
}