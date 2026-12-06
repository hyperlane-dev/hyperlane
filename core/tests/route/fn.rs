use super::*;

#[tokio::test]
#[should_panic(expected = "EmptyPattern")]
async fn empty_route() {
    let _server: &Server = Server::default().route::<TestRoute>(EMPTY_STR);
}

#[tokio::test]
#[should_panic(expected = "DuplicatePattern")]
async fn duplicate_route() {
    let _server: &Server = Server::default()
        .route::<TestRoute>(ROOT_PATH)
        .route::<TestRoute>(ROOT_PATH);
}

#[test]
fn route_path_type_inference() {
    let mut server: Server = Server::default();
    server.route::<TestRoute>("/infer/str");
    let owned_path: String = "/infer/string".to_string();
    server.route::<TestRoute>(owned_path);
    let ref_path: String = "/infer/ref".to_string();
    server.route::<TestRoute>(&ref_path);
    server
        .route::<TestRoute>("/infer/chain/a")
        .route::<TestRoute>("/infer/chain/b");
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert_eq!(route_matcher.get_static_route().len(), 5);
}

#[test]
fn get_route() {
    let mut server: Server = Server::default();
    server
        .route::<TestRoute>(ROOT_PATH)
        .route::<TestRoute>("/dynamic/{routing}")
        .route::<TestRoute>("/regex/{file:^.*$}");
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    for key in route_matcher.get_static_route().keys() {
        println!("Static route: {key}");
    }
    for value in route_matcher.get_dynamic_route().values() {
        for (route_pattern, _) in value {
            println!("Dynamic route: {route_pattern}");
        }
    }
    for value in route_matcher.get_regex_route().values() {
        for (route_pattern, _) in value {
            println!("Regex route: {route_pattern}");
        }
    }
}

#[test]
fn segment_count_optimization() {
    let mut server: Server = Server::default();
    server.route::<TestRoute>("/users/{id}");
    server.route::<TestRoute>("/users/{id}/posts");
    server.route::<TestRoute>("/users/{id}/posts/{post_id}");
    server.route::<TestRoute>("/api/v1/users/{id}");
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert!(
        route_matcher.get_dynamic_route().contains_key(&2),
        "Should have 2-segment routes"
    );
    assert!(
        route_matcher.get_dynamic_route().contains_key(&3),
        "Should have 3-segment routes"
    );
    assert!(
        route_matcher.get_dynamic_route().contains_key(&4),
        "Should have 4-segment routes"
    );
    assert_eq!(route_matcher.get_dynamic_route().get(&2).unwrap().len(), 1);
    assert_eq!(route_matcher.get_dynamic_route().get(&3).unwrap().len(), 1);
    assert_eq!(route_matcher.get_dynamic_route().get(&4).unwrap().len(), 2);
}

#[test]
fn regex_route_segment_count() {
    let mut server: Server = Server::default();
    server.route::<TestRoute>("/files/{path:.*}");
    server.route::<TestRoute>("/api/{version:\\d+}/users");
    server.route::<TestRoute>("/api/{version:\\d+}/posts/{id:\\d+}");
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert!(
        route_matcher.get_regex_route().contains_key(&2),
        "Should have 2-segment regex routes"
    );
    assert!(
        route_matcher.get_regex_route().contains_key(&3),
        "Should have 3-segment regex routes"
    );
    assert!(
        route_matcher.get_regex_route().contains_key(&4),
        "Should have 4-segment regex routes"
    );
}

#[test]
fn mixed_route_types() {
    let mut server: Server = Server::default();
    server.route::<TestRoute>("/");
    server.route::<TestRoute>("/about");
    server.route::<TestRoute>("/users/{id}");
    server.route::<TestRoute>("/posts/{slug}");
    server.route::<TestRoute>("/files/{path:.*}");
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert_eq!(route_matcher.get_static_route().len(), 2);
    assert!(route_matcher.get_dynamic_route().contains_key(&2));
    assert!(route_matcher.get_regex_route().contains_key(&2));
}

#[test]
fn large_dynamic_routes() {
    const ROUTE_COUNT: u32 = 1000;
    let mut server: Server = Server::default();
    let start_insert: Instant = Instant::now();
    for i in 0..ROUTE_COUNT {
        let path: String = format!("/api/resource{i}/{{id}}");
        server.route::<TestRoute>(&path);
    }
    let insert_duration: Duration = start_insert.elapsed();
    println!(
        "Inserted {} dynamic routes in: {:?}",
        ROUTE_COUNT, insert_duration
    );
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert!(!route_matcher.get_dynamic_route().is_empty());
    let mut ctx: Context = Context::default();
    let start_match: Instant = Instant::now();
    for i in 0..ROUTE_COUNT {
        let path: String = format!("/api/resource{i}/123");
        let _: Option<&ServerHookHandler> = route_matcher.try_resolve_route(&mut ctx, &path);
    }
    let match_duration: Duration = start_match.elapsed();
    println!(
        "Matched {} dynamic routes in: {:?}",
        ROUTE_COUNT, match_duration
    );
    println!(
        "Average per dynamic route match: {:?}",
        match_duration / ROUTE_COUNT
    );
}

#[test]
fn large_regex_routes() {
    const ROUTE_COUNT: u32 = 1000;
    let mut server: Server = Server::default();
    let start_insert: Instant = Instant::now();
    for i in 0..ROUTE_COUNT {
        let path: String = format!("/api/resource{i}/{{id:[0-9]+}}");
        server.route::<TestRoute>(&path);
    }
    let insert_duration: Duration = start_insert.elapsed();
    println!(
        "Inserted {} regex routes in: {:?}",
        ROUTE_COUNT, insert_duration
    );
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert!(!route_matcher.get_regex_route().is_empty());
    let mut ctx: Context = Context::default();
    let start_match: Instant = Instant::now();
    for i in 0..ROUTE_COUNT {
        let path: String = format!("/api/resource{i}/123");
        let _: Option<&ServerHookHandler> = route_matcher.try_resolve_route(&mut ctx, &path);
    }
    let match_duration: Duration = start_match.elapsed();
    println!(
        "Matched {} regex routes in: {:?}",
        ROUTE_COUNT, match_duration
    );
    println!(
        "Average per regex route match: {:?}",
        match_duration / ROUTE_COUNT
    );
}

#[test]
fn large_tail_regex_routes() {
    const ROUTE_COUNT: u32 = 1000;
    let mut server: Server = Server::default();
    let start_insert: Instant = Instant::now();
    for i in 0..ROUTE_COUNT {
        let path: String = format!("/api/resource{i}/{{path:.*}}");
        server.route::<TestRoute>(&path);
    }
    let insert_duration: Duration = start_insert.elapsed();
    println!(
        "Inserted {} tail regex routes in: {:?}",
        ROUTE_COUNT, insert_duration
    );
    let route_matcher: RouteMatcher = server.get_route_matcher().clone();
    assert!(!route_matcher.get_regex_route().is_empty());
    let mut ctx: Context = Context::default();
    let start_match: Instant = Instant::now();
    for i in 0..ROUTE_COUNT {
        let path: String = format!("/api/resource{i}/some/nested/path");
        let _: Option<&ServerHookHandler> = route_matcher.try_resolve_route(&mut ctx, &path);
    }
    let match_duration: Duration = start_match.elapsed();
    println!(
        "Matched {} tail regex routes in: {:?}",
        ROUTE_COUNT, match_duration
    );
    println!(
        "Average per tail regex route match: {:?}",
        match_duration / ROUTE_COUNT
    );
}

#[test]
fn route_segment_debug_display_and_clone() {
    let s1: RouteSegment = RouteSegment::Static("a".to_owned());
    let s2: RouteSegment = RouteSegment::Static("b".to_owned());
    let d1: RouteSegment = RouteSegment::Dynamic("x".to_owned());
    let d2: RouteSegment = RouteSegment::Dynamic("y".to_owned());
    let r1: RouteSegment = RouteSegment::Regex("k".to_owned(), Regex::new("^[0-9]+$").unwrap());
    let r2: RouteSegment = RouteSegment::Regex("k".to_owned(), Regex::new("^[a-z]+$").unwrap());
    let r3: RouteSegment = RouteSegment::Regex("z".to_owned(), Regex::new("^[0-9]+$").unwrap());
    let mut seen_hashes: HashSet<u64> = HashSet::new();
    for seg in [
        s1.clone(),
        s2.clone(),
        d1.clone(),
        d2.clone(),
        r1.clone(),
        r2.clone(),
        r3.clone(),
    ] {
        let dbg: String = format!("{seg:?}");
        let disp: String = format!("{seg}");
        assert!(!dbg.is_empty());
        assert!(!disp.is_empty());
        let mut hasher: DefaultHasher = DefaultHasher::new();
        seg.hash(&mut hasher);
        assert!(seen_hashes.insert(hasher.finish()));
    }
    assert_eq!(s1.partial_cmp(&s2), Some(Ordering::Less));
    assert_eq!(d1.partial_cmp(&d2), Some(Ordering::Less));
    assert_eq!(r1.partial_cmp(&r2), Some(Ordering::Less));
    assert_eq!(r1.partial_cmp(&r3), Some(Ordering::Less));
    assert_eq!(s1.cmp(&d1), Ordering::Less);
    assert_eq!(d1.cmp(&s1), Ordering::Greater);
    assert_eq!(d1.cmp(&r1), Ordering::Less);
    assert_eq!(r1.cmp(&d1), Ordering::Greater);
    assert_eq!(s1, s1.clone());
    assert_eq!(d1, d1.clone());
    assert_eq!(r1, r1.clone());
    assert_ne!(r1, r2);
    assert_ne!(r1, r3);
    assert_ne!(s1, d1);
    assert_ne!(d1, r1);
}

#[test]
fn route_pattern_matcher_and_fast_ascii_full_coverage() {
    let p_a: RoutePattern = RoutePattern::new("/a/{id}").unwrap();
    let p_b: RoutePattern = RoutePattern::new("/b/{id}").unwrap();
    assert_eq!(p_a, p_a.clone());
    assert_ne!(p_a, p_b);
    assert_eq!(p_a.partial_cmp(&p_b), Some(Ordering::Less));
    let mut h1: DefaultHasher = DefaultHasher::new();
    let mut h2: DefaultHasher = DefaultHasher::new();
    p_a.hash(&mut h1);
    p_a.clone().hash(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert!(matches!(
        RoutePattern::new("/bad/{x:[}"),
        Err(RouteError::InvalidRegexPattern(_))
    ));
    let mut m1: RouteMatcher = RouteMatcher::new();
    let mut m2: RouteMatcher = RouteMatcher::new();
    let mut ctx: Context = Context::default();
    assert!(m1.try_resolve_route(&mut ctx, "/missing").is_none());
    m1.add("/s1", Hook::default_handler()).unwrap();
    assert_ne!(m1, m2);
    m2.add("/s2", Hook::default_handler()).unwrap();
    assert_ne!(m1, m2);
    m2.add("/s1", Hook::default_handler()).unwrap();
    m1.add("/s2", Hook::default_handler()).unwrap();
    assert_eq!(m1, m2);
    assert!(m1.try_resolve_route(&mut ctx, "/s1").is_some());
    m1.add("/d/{a}", Hook::default_handler()).unwrap();
    assert!(matches!(
        m1.add("/d/{a}", Hook::default_handler()),
        Err(RouteError::DuplicatePattern(_))
    ));
    assert_ne!(m1, m2);
    m2.add("/d/{a}/{b}", Hook::default_handler()).unwrap();
    assert_ne!(m1, m2);
    let mut m3: RouteMatcher = m1.clone();
    m3.add("/e/{a}", Hook::default_handler()).unwrap();
    assert_ne!(m1, m3);
    let mut m4: RouteMatcher = RouteMatcher::new();
    m4.add("/s1", Hook::default_handler()).unwrap();
    m4.add("/s2", Hook::default_handler()).unwrap();
    m4.add("/e/{a}", Hook::default_handler()).unwrap();
    assert_ne!(m1, m4);
    let mut m5: RouteMatcher = m1.clone();
    assert_eq!(m1, m5);
    m1.add("/r/{a:[0-9]+}", Hook::default_handler()).unwrap();
    assert_ne!(m1, m5);
    m5.add("/r/{a:[0-9]+}/{b:[a-z]+}", Hook::default_handler())
        .unwrap();
    assert_ne!(m1, m5);
    let mut m6: RouteMatcher = m1.clone();
    m6.add("/q/{a:[0-9]+}", Hook::default_handler()).unwrap();
    assert_ne!(m1, m6);
    let mut m7: RouteMatcher = RouteMatcher::new();
    m7.add("/s1", Hook::default_handler()).unwrap();
    m7.add("/s2", Hook::default_handler()).unwrap();
    m7.add("/d/{a}", Hook::default_handler()).unwrap();
    m7.add("/q/{a:[0-9]+}", Hook::default_handler()).unwrap();
    assert_ne!(m1, m7);
    assert_eq!(m1, m1.clone());
    for raw in [
        "/p/{x:a}",
        "/p/{x:[a-z]}",
        "/p/{x:\\d+}",
        "/p/{x:\\d*}",
        "/p/{x:\\w+}",
        "/p/{x:\\w*}",
        "/p/{x:a+}",
        "/p/{x:ab]+}",
        "/p/{x:[ab+}",
        "/p/{x:[^a]+}",
        "/p/{x:[é]+}",
        "/p/{x:[\\d]+}",
        "/p/{x:[[a]+}",
        "/p/{x:[]a]+}",
        "/p/{x:[a-é]+}",
        "/p/{x:[z-a]+}",
        "/p/{x:[a-\\]+}",
        "/p/{x:[a-[]+}",
        "/p/{x:[a-]]+}",
        "/p/{x:[0-9a-z_]+}",
        "/p/{x:[a-z]*}",
        "/p/{x:[a]b+}",
        "/p/{x:[a&&[b]]+}",
        "/p/{x:[abc]+}",
        "/literal/{open",
    ] {
        let _res: Result<RoutePattern, RouteError> = RoutePattern::new(raw);
    }
    let seg: RouteSegment = RouteSegment::Static("s".to_owned());
    assert!(!format!("{seg}").is_empty());
    assert!(!format!("{seg:#}").is_empty());
    assert!(!format!("{seg:1}").is_empty());
    assert!(!format!("{seg:.1}").is_empty());
    let word_pat: RoutePattern = RoutePattern::new("/w/{v:\\w+}").unwrap();
    let word_star: RoutePattern = RoutePattern::new("/w/{v:\\w*}").unwrap();
    let fast_w: FastAsciiClass = word_pat.fast_ascii_classes()[1].unwrap();
    let fast_ws: FastAsciiClass = word_star.fast_ascii_classes()[1].unwrap();
    assert!(!fast_w.is_match(""));
    assert!(fast_ws.is_match(""));
    assert!(!fast_w.is_match("é"));
    assert!(fast_w.is_match("09AZaz_"));
    assert!(!fast_w.is_match("-"));
    assert!(!fast_w.is_match("~"));
    let mut params: HashMapXxHash3_64<String, String> = HashMapXxHash3_64::default();
    let root_pat: RoutePattern = RoutePattern::new("/").unwrap();
    assert!(root_pat.try_match_path_into("/", &mut params));
    assert!(!root_pat.try_match_path_into("/x", &mut params));
    let static_pat: RoutePattern = RoutePattern::new("/only/static").unwrap();
    assert!(static_pat.try_match_path_into("/only/static", &mut params));
    assert!(!static_pat.try_match_path_into("/", &mut params));
    assert!(!static_pat.try_match_path_into("/only//static", &mut params));
    assert!(!static_pat.try_match_path_into("/only/static/extra", &mut params));
    assert!(!static_pat.try_match_path_into("/only", &mut params));
    let mid_regex: RoutePattern = RoutePattern::new("/m/{a:[0-9]+}/{b:(?:foo|bar)}/end").unwrap();
    assert!(!mid_regex.try_match_path_into("/m/abc/foo/end", &mut params));
    assert!(!mid_regex.try_match_path_into("/m/123/baz/end", &mut params));
    assert!(mid_regex.try_match_path_into("/m/123/foo/end", &mut params));
    assert!(mid_regex.try_match_path_into("/m/456/bar/end", &mut params));
    params.clear();
    params.insert("x".to_owned(), "1".to_owned());
    params.insert("y".to_owned(), "2".to_owned());
    assert!(mid_regex.try_match_path_into("/m/789/foo/end", &mut params));
    let big_dyn_pat: String = (0..18)
        .map(|i: usize| format!("{{p{i}}}"))
        .collect::<Vec<String>>()
        .join("/");
    let big_dyn: RoutePattern = RoutePattern::new(&format!("/{big_dyn_pat}")).unwrap();
    let big_path: String = (0..18)
        .map(|i: usize| format!("v{i}"))
        .collect::<Vec<String>>()
        .join("/");
    assert!(big_dyn.try_match_path_into(&format!("/{big_path}"), &mut params));
    let mut big_mid_regex_parts: Vec<String> =
        (0..17).map(|i: usize| format!("{{p{i}}}")).collect();
    big_mid_regex_parts.push("{r:[0-9]+}".to_owned());
    big_mid_regex_parts.push("end".to_owned());
    let big_mid_regex: RoutePattern =
        RoutePattern::new(&format!("/{}", big_mid_regex_parts.join("/"))).unwrap();
    let mut big_mid_vals: Vec<String> = (0..17).map(|i: usize| format!("v{i}")).collect();
    big_mid_vals.push("99".to_owned());
    big_mid_vals.push("end".to_owned());
    assert!(
        big_mid_regex.try_match_path_into(&format!("/{}", big_mid_vals.join("/")), &mut params)
    );
    let tail_pat: RoutePattern =
        RoutePattern::new("/t/{d}/{r1:[0-9]+}/{r2:(?:ok|no)}/{tail:[a-z]*}").unwrap();
    assert!(!tail_pat.try_match_path_into("/t", &mut params));
    assert!(!tail_pat.try_match_path_into("/t//1/ok/abc", &mut params));
    assert!(!tail_pat.try_match_path_into("/x/v/1/ok/abc", &mut params));
    assert!(!tail_pat.try_match_path_into("/t/v/bad/ok/abc", &mut params));
    assert!(!tail_pat.try_match_path_into("/t/v/1/bad/abc", &mut params));
    assert!(!tail_pat.try_match_path_into("/t/v/1/ok/123", &mut params));
    assert!(tail_pat.try_match_path_into("/t/v/1/ok", &mut params));
    assert!(tail_pat.try_match_path_into("/t/v/1/ok/abc", &mut params));
    assert!(tail_pat.try_match_path_into("/t/v2/2/no/xyz", &mut params));
    params.remove("r1");
    params.insert("wrong".to_owned(), "x".to_owned());
    assert!(tail_pat.try_match_path_into("/t/v3/3/ok/q", &mut params));
    params.remove("tail");
    params.insert("wrong2".to_owned(), "y".to_owned());
    assert!(tail_pat.try_match_path_into("/t/v4/4/ok/w", &mut params));
    let mut big_tail_parts: Vec<String> = (0..17).map(|i: usize| format!("{{p{i}}}")).collect();
    big_tail_parts.push("{r:[0-9]+}".to_owned());
    big_tail_parts.push("{tail:.*}".to_owned());
    let big_tail: RoutePattern =
        RoutePattern::new(&format!("/{}", big_tail_parts.join("/"))).unwrap();
    let mut big_tail_vals: Vec<String> = (0..17).map(|i: usize| format!("v{i}")).collect();
    big_tail_vals.push("42".to_owned());
    big_tail_vals.push("rest/of/path".to_owned());
    assert!(big_tail.try_match_path_into(&format!("/{}", big_tail_vals.join("/")), &mut params));
    let mut res_matcher: RouteMatcher = RouteMatcher::new();
    res_matcher
        .add("/mid/{id:[0-9]+}/end", Hook::default_handler())
        .unwrap();
    res_matcher
        .add("/deep/a/b/c/{tail:.*}", Hook::default_handler())
        .unwrap();
    res_matcher
        .add("/tail/{tail:.*}", Hook::default_handler())
        .unwrap();
    assert!(res_matcher.try_resolve_route(&mut ctx, "/").is_none());
    assert!(
        res_matcher
            .try_resolve_route(&mut ctx, "/mid/123/end")
            .is_some()
    );
    assert!(
        res_matcher
            .try_resolve_route(&mut ctx, "/tail/a/b/c")
            .is_some()
    );
    let pat_dbg: RoutePattern = RoutePattern::new("/a/{id}/{n:[0-9]+}").unwrap();
    assert!(!format!("{pat_dbg:#?}").is_empty());
    for seg in [
        RouteSegment::Static("a".to_owned()),
        RouteSegment::Dynamic("b".to_owned()),
        RouteSegment::Regex("c".to_owned(), Regex::new("^[0-9]+$").unwrap()),
    ] {
        assert_debug_write_errors(&seg);
    }
    assert!(
        res_matcher
            .try_resolve_route(&mut ctx, "/nomatch/a/b")
            .is_none()
    );
}
