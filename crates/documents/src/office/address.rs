const REMOTE_SCHEMES: [&str; 5] = ["http://", "https://", "ftp://", "http:\\\\", "https:\\\\"];

pub fn is_remote(address: &str) -> bool {
    let address = address.trim().to_ascii_lowercase();
    if REMOTE_SCHEMES.iter().any(|scheme| address.contains(scheme)) {
        return true;
    }
    match address.strip_prefix("file:") {
        Some(path) => file_address_names_host(&path.replace('\\', "/")),
        None => is_network_path(&address.replace('\\', "/")),
    }
}

fn file_address_names_host(path: &str) -> bool {
    let body = path.trim_start_matches('/');
    let slashes = path.len() - body.len();
    let is_drive = matches!(body.as_bytes(), [_, b':' | b'|', ..]);
    let is_this_computer = body.starts_with("localhost/");
    !is_drive && !is_this_computer && !body.is_empty() && (slashes == 2 || slashes >= 4)
}

fn is_network_path(path: &str) -> bool {
    match path.strip_prefix("//") {
        Some(device) if device.starts_with("?/") || device.starts_with("./") => {
            device.get(2..).is_some_and(|rest| rest.starts_with("unc/"))
        }
        Some(host) => !host.trim_start_matches('/').is_empty(),
        None => false,
    }
}
