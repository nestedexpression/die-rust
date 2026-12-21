use super::super::pe_import_model::{Function, Library};
use super::*;
fn model() -> Imports {
    let mut m = Imports::default();
    for (index, name) in ["ALPHA.dll", "BetaCase.DLL"].into_iter().enumerate() {
        let mut lib = Library {
            index,
            name: name.to_string(),
            ..Default::default()
        };
        lib.functions.push(Function {
            index: 0,
            name: format!("Symbol{index}"),
            thunk: 0x1040,
            hint: 0x7,
            ..Default::default()
        });
        lib.functions.push(Function {
            index: 1,
            ordinal: 42,
            ..Default::default()
        });
        m.libraries.push(lib);
    }
    m
}
#[test]
fn import_proxy_and_exports() {
    let m = model();
    let mut g = Grid::default();
    let libraries = Source {
        model: &m,
        dll: None,
        kind: Kind::Libraries,
    };
    g.initialize(libraries);
    g.sorted = Some((7, true));
    g.rebuild(libraries);
    assert_eq!(g.order, [1, 0]);
    assert_eq!(g.selected, Some(0));
    g.filters[7] = "case.".to_string();
    g.rebuild(libraries);
    assert_eq!(g.order, [1]);
    assert_eq!(g.selected, Some(1));
    let mut out = vec![];
    g.export(libraries, &mut out).unwrap();
    let output = String::from_utf8(out).unwrap();
    assert!(output.starts_with(
        "#\tOriginalFirstThunk\tTimeDateStamp\tForwarderChain\tName\tFirstThunk\tHash\tName\r\n1\t"
    ));
    assert!(output.ends_with("BetaCase.DLL\r\n"));
    assert!(!output.contains("ALPHA.dll"));
    let functions = Source {
        kind: Kind::Functions,
        dll: Some(g.order[0]),
        ..libraries
    };
    g.initialize(functions);
    assert_eq!(functions.row(0).unwrap()[4], "Symbol1");
    assert_eq!(functions.row(1).unwrap(), ["1", "", "0000002a", "", ""]);
    let info = Source {
        kind: Kind::Info,
        ..libraries
    };
    g.initialize(info);
    let mut out = vec![];
    g.export(info, &mut out).unwrap();
    assert_eq!(out, b"0\tALPHA.dll\t\t\r\n1\tBetaCase.DLL\t\t\r\n");
}
#[test]
fn import_menu_retains_header_order_and_omits_empty_values() {
    let model = model();
    let s = Source {
        model: &model,
        dll: Some(0),
        kind: Kind::Functions,
    };
    let menu = RowMenu::new(s.kind, 0, s.row(0).unwrap(), pos2(0., 0.));
    assert_eq!(menu.copy_columns(), [0, 1, 2, 3, 4, 0, 1, 3, 4]);
    let menu = RowMenu::new(s.kind, 1, s.row(1).unwrap(), pos2(0., 0.));
    assert_eq!(menu.copy_columns(), [0, 1, 2, 3, 4, 0, 2]);
}
#[test]
fn virtual_columns_and_whole_rows() {
    let g = Layout::new(
        rect(263., 92., 1074., 173.),
        Kind::Libraries.widths(),
        Kind::Libraries,
        14,
    );
    assert_eq!(g.body.top(), 141.);
    assert_eq!(g.rows, 6);
    assert!(g.vertical.is_some());
    assert!(g.horizontal.is_none());
    assert_eq!(g.at(1160., g.origin(0)), 7);
    let g = Layout::new(
        rect(163., 92., 641., 174.),
        Kind::Libraries.widths(),
        Kind::Libraries,
        2,
    );
    assert!(g.horizontal.is_some());
    assert!(g.vertical.is_none());
    assert_eq!(
        g.origin(g.widths.len() - g.columns) + g.widths.iter().sum::<f32>(),
        g.view.right()
    );
}

#[test]
fn pe_import_split_follows_native_widths_until_dragged() {
    for (width, expected) in [
        (700., 127.),
        (780., 142.),
        (815., 148.),
        (915., 167.),
        (940., 172.),
        (960., 175.),
        (1024., 187.),
        (1137., 209.),
        (1250., 230.),
        (1348., 248.),
        (1363., 251.),
        (1430., 264.),
        (1450., 267.),
        (1490., 275.),
        (1520., 281.),
        (1840., 281.),
    ] {
        let area = rect(11., 39., width - 22., 435.);
        assert_eq!(
            super::super::preferred_tree_width("PE", area, 0.),
            expected,
            "width {width}"
        );
        assert_eq!(super::super::preferred_tree_width("PE", area, 193.), 193.);
        assert_eq!(super::super::preferred_tree_width("Binary", area, 0.), 224.);
    }
}
