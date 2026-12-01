use super::*;

#[test]
fn test_graphql_query_mutation_alias_variables_and_dos_caps() {
    let plugin: GraphqlPlugin = GraphqlPlugin::new(
        GraphqlConfig::default()
            .with_max_depth(3)
            .with_max_fields(10),
    )
    .with_query("user", |args: &GraphqlFieldArgs| {
        let id: i64 = args.arg_i64("id").unwrap_or(0);
        Ok(json!({ "id": id, "name": "Alice", "secret": "hidden" }))
    })
    .with_mutation("ping", |args: &GraphqlFieldArgs| {
        let msg: &str = args.arg_str("msg").unwrap_or("pong");
        Ok(json!(msg))
    });
    let mut vars: Map<String, Value> = Map::new();
    let _: Option<Value> = vars.insert("uid".to_owned(), json!(7));
    let req: GraphqlRequest = GraphqlRequest {
        query: "query GetUser($uid: Int) { profile: user(id: $uid) { id name } }".to_owned(),
        operation_name: Some("GetUser".to_owned()),
        variables: vars,
    };
    let res: GraphqlResponse = plugin.execute(&req, true);
    assert!(res.get_errors().is_empty());
    assert_eq!(
        res.try_get_data().as_ref().unwrap(),
        &json!({ "profile": { "id": 7, "name": "Alice" } })
    );
    let get_mut: GraphqlRequest = GraphqlRequest {
        query: "mutation { ping(msg: \"hi\") }".to_owned(),
        operation_name: None,
        variables: Map::new(),
    };
    assert!(!plugin.execute(&get_mut, false).get_errors().is_empty());
    assert_eq!(
        plugin
            .execute(&get_mut, true)
            .try_get_data()
            .as_ref()
            .unwrap(),
        &json!({ "ping": "hi" })
    );
    let deep: GraphqlRequest = GraphqlRequest {
        query: "{ a { b { c { d } } } }".to_owned(),
        operation_name: None,
        variables: Map::new(),
    };
    assert!(!plugin.execute(&deep, true).get_errors().is_empty());
}
