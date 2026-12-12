/// Strip anything leading which makes a path absolute or relative to `.`.
pub(crate) fn relative(path: &str) -> &str {
    let mut path = path;

    while let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix('/')) {
        path = rest;
    }

    if path == "." { "" } else { path }
}

#[cfg(test)]
mod tests {
    #[test]
    fn leading_path_components_are_stripped() {
        for (path, expected) in [
            ("./", ""),
            (".", ""),
            ("/", ""),
            ("./a", "a"),
            (".//a/", "a/"),
            ("//a", "a"),
            (".a", ".a"),
            ("../a", "../a"),
            ("./../a", "../a"),
        ] {
            assert_eq!(super::relative(path), expected, "{path}");
        }
    }
}
