//! The same cheat cases as tests/pool.rs in the Rust crate, against the Cairo statement.
use super::fixture::build;
use super::spend::{InputNote, Spend, VALUE_LIMIT, check, nk_of, nullifier};

fn honest() -> Spend {
    build(7, 400, 250, 300, 100, 0)
}

#[test]
fn honest_spend_passes_and_outputs_the_public_part() {
    let s = honest();
    let out = check(@s);
    assert(out.len() == 10, 'output length');
    assert(*out.at(0) == s.root, 'root');
    assert(*out.at(1) == s.asp_root, 'asp root');
    assert(*out.at(2) == nullifier(nk_of(s.in_0.sk), s.in_0.rho, s.in_0.position), 'nf 0');
    assert(*out.at(2) != *out.at(3), 'distinct nullifiers');
    assert(*out.at(6) == 100, 'pub_out');
    assert(*out.at(7) == 0, 'mode');
    assert(*out.at(8) == 0, 'label stays private in mode 0');
    assert(*out.at(9) == s.statement_hash, 'statement hash');
}

#[test]
#[should_panic(expected: ('values do not balance',))]
fn inflation_by_one_unit_fails() {
    let mut s = honest();
    s.out_0.value += 1;
    check(@s);
}

#[test]
#[should_panic(expected: ('values do not balance',))]
fn withdrawing_more_than_the_inputs_fails() {
    let mut s = honest();
    s.pub_out += 1;
    check(@s);
}

#[test]
fn a_negative_value_cannot_even_be_encoded() {
    // A "negative" output that would balance in the field (p - 1) is not a u64, so the arguments don't parse.
    let s = honest();
    let mut ser = array![];
    s.serialize(ref ser);
    let mut patched: Array<felt252> = array![];
    // the second output's value is the fourth felt from the end (then its rho, pub_out, statement_hash)
    let n = ser.len();
    let mut i = 0;
    while i < n {
        patched.append(if i == n - 4 { -1 } else { *ser.at(i) });
        i += 1;
    }
    let mut span = patched.span();
    let parsed: Option<Spend> = Serde::deserialize(ref span);
    assert(parsed.is_none(), 'p - 1 parsed as a u64');
}

#[test]
#[should_panic(expected: ('value out of range',))]
fn a_value_at_2_pow_49_fails() {
    let s = build(7, VALUE_LIMIT, 0, VALUE_LIMIT, 0, 0);
    check(@s);
}

#[test]
#[should_panic(expected: ('value out of range',))]
fn pub_out_at_2_pow_49_fails() {
    let mut s = honest();
    s.pub_out = VALUE_LIMIT;
    check(@s);
}

#[test]
#[should_panic(expected: ('note not in tree',))]
fn wrong_root_fails() {
    let mut s = honest();
    s.root += 1;
    check(@s);
}

#[test]
#[should_panic(expected: ('note not in tree',))]
fn someone_elses_note_fails() {
    let mut s = honest();
    s.in_0.sk += 1;
    check(@s);
}

#[test]
#[should_panic(expected: ('note not in tree',))]
fn another_position_fails() {
    // the nullifier depends on the position, so a spend may not claim another position for the same note
    let mut s = honest();
    s.in_0.position += 2;
    check(@s);
}

#[test]
#[should_panic(expected: ('position out of range',))]
fn a_position_outside_the_tree_fails() {
    let mut s = honest();
    s.in_0.position += 0x100000;
    check(@s);
}

#[test]
#[should_panic(expected: ('dummy input has value',))]
fn a_dummy_input_with_value_fails() {
    let mut s = honest();
    s.in_1.real = false;
    check(@s);
}

#[test]
fn a_dummy_input_with_zero_value_passes() {
    let mut s = build(7, 400, 0, 300, 100, 0);
    s.in_1 = InputNote { sk: 99, value: 0, rho: 98, position: 5, real: false, path: array![] };
    check(@s);
}

#[test]
#[should_panic(expected: ('same note twice',))]
fn the_same_note_twice_fails() {
    let mut s = build(7, 400, 400, 500, 300, 0);
    s.in_1 = s.in_0.clone();
    check(@s);
}

#[test]
#[should_panic(expected: ('note not in tree',))]
fn a_label_change_breaks_the_commitments() {
    let mut s = honest();
    s.label += 1;
    check(@s);
}

#[test]
#[should_panic(expected: ('label not in set',))]
fn a_label_outside_the_association_set_fails() {
    let mut s = honest();
    s.asp_root += 1;
    check(@s);
}

#[test]
fn ragequit_publishes_the_label_and_skips_the_set() {
    let mut s = build(7, 400, 250, 0, 650, 1);
    s.asp_root = 0;
    s.asp_path = array![];
    let out = check(@s);
    assert(*out.at(7) == 1, 'mode');
    assert(*out.at(8) == s.label, 'label is public in ragequit');
}

#[test]
#[should_panic(expected: ('bad mode',))]
fn an_unknown_mode_fails() {
    let s = build(7, 400, 250, 300, 100, 2);
    check(@s);
}

#[test]
#[should_panic(expected: ('path length',))]
fn a_short_path_fails() {
    let mut s = honest();
    s.in_0.path = array![1, 2, 3];
    check(@s);
}
