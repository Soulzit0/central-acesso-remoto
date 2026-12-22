//! Central Remoto: o RustDesk com nome próprio, usado só entre PCs da mesma rede Tailscale.
//! No IP direto o RustDesk não cifra a sessão; quem cifra é a Tailscale. Por isso nenhum outro
//! endereço entra ou sai daqui, e nenhum servidor público é procurado.
use hbb_common::serde_json;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};

/// Sem servidor de ID, sem relay e sem teste de NAT: só conexão por endereço.
pub const DIRECT_ONLY: bool = true;

pub fn client_config() -> HashMap<String, serde_json::Value> {
    serde_json::from_str(include_str!("central.json")).unwrap_or_default()
}

/// Faixas da Tailscale: 100.64.0.0/10 e fd7a:115c:a1e0::/48.
pub fn is_tailscale(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.octets()[0] == 100 && v4.octets()[1] & 0xC0 == 64,
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Destino digitado ou recebido pela linha de comando: endereço da Tailscale, com ou sem porta.
/// O que `is_ip_str` não reconhece seguiria para o servidor público, então também é recusado.
pub fn is_allowed_target(peer: &str) -> bool {
    if !hbb_common::is_ip_str(peer) {
        return false;
    }
    let bare = peer.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>()
        .or_else(|_| peer.parse::<SocketAddr>().map(|a| a.ip()))
        .map_or(false, is_tailscale)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tailscale_addresses_are_allowed() {
        for ok in [
            "100.64.0.1",
            "100.127.255.254:21118",
            "fd7a:115c:a1e0::1",
            "[fd7a:115c:a1e0::1]:21118",
        ] {
            assert!(is_allowed_target(ok), "{ok}");
        }
        for bad in [
            "100.63.255.255",
            "100.128.0.1",
            "192.168.1.10",
            "127.0.0.1:21118",
            "::1",
            "fd7b:115c:a1e0::1",
            "123456789",
            "pc.exemplo.com:21118",
            "[100.93.63.97]",
            "[fd7a:115c:a1e0::1]",
            "::ffff:100.93.63.97",
            "",
        ] {
            assert!(!is_allowed_target(bad), "{bad}");
        }
    }

    #[test]
    fn embedded_config_is_valid_and_keeps_the_safe_choices() {
        let config = client_config();
        assert_eq!(config["app-name"], "CentralRemoto");
        assert_eq!(config["override-settings"]["approve-mode"], "click");
        assert_eq!(config["override-settings"]["direct-server"], "Y");
        // "full" ignoraria as permissões negadas uma a uma.
        assert_eq!(config["override-settings"]["access-mode"], "custom");
        // Windows em inglês também mostra o pedido de acesso em português.
        assert_eq!(config["default-settings"]["lang"], "pt-br");
        for off in ["enable-camera", "enable-terminal", "enable-tunnel"] {
            assert_eq!(config["default-settings"][off], "N");
        }
    }
}
