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

/// PCs que entram sem alguém aceitar. A lista fica no registro da máquina, que só um administrador
/// altera; sem ela, todo acesso continua pedindo o clique. Os dois lados da conexão precisam ser da
/// Tailscale: com ela desligada, um endereço igual vindo da rede de casa não vale.
pub fn is_trusted(peer: IpAddr, local: IpAddr) -> bool {
    in_trusted_list(&trusted_list(), peer, local)
}

fn in_trusted_list(list: &str, peer: IpAddr, local: IpAddr) -> bool {
    is_tailscale(peer)
        && is_tailscale(local)
        && list
            .split(',')
            .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
            .any(|ip| ip.to_canonical() == peer.to_canonical())
}

#[cfg(windows)]
fn trusted_list() -> String {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\CentralRemotoAcesso")
        .and_then(|key| key.get_value("PcsSemPedido"))
        .unwrap_or_default()
}

#[cfg(not(windows))]
fn trusted_list() -> String {
    String::new()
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
    fn only_listed_tailscale_peers_skip_the_click() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let here = ip("100.64.0.2");
        let list = "100.64.0.1, 192.168.1.10,lixo";
        assert!(in_trusted_list(list, ip("100.64.0.1"), here));
        assert!(in_trusted_list(list, ip("::ffff:100.64.0.1"), ip("::ffff:100.64.0.2")));
        assert!(!in_trusted_list(list, ip("100.64.0.3"), here));
        assert!(!in_trusted_list(list, ip("192.168.1.10"), here));
        assert!(!in_trusted_list(list, ip("100.64.0.1"), ip("192.168.1.20")));
        assert!(!in_trusted_list(list, ip("100.64.0.1"), ip("0.0.0.0")));
        assert!(!in_trusted_list("", ip("100.64.0.1"), here));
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
