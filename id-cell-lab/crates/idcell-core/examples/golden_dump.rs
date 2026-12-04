//! 导出跨实现金样本帧：控制台打印十六进制清单与 C 头文件。
//!
//! 用法：
//!   cargo run -p idcell-core --example golden_dump
//!   cargo run -p idcell-core --example golden_dump -- --c > ..\id-cell-refimpl\tests\idcell_golden_vectors.h

use idcell_core::golden;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let dump_c = std::env::args().any(|a| a == "--c");
    if dump_c {
        println!("/* 由 idcell-core 的 golden_dump 生成，请勿手工修改。 */");
        println!("#ifndef IDCELL_GOLDEN_VECTORS_H");
        println!("#define IDCELL_GOLDEN_VECTORS_H");
        println!();
        println!("typedef struct {{ const char *name; const char *hex; }} idcell_golden_t;");
        println!("static const idcell_golden_t idcell_golden_vectors[] = {{");
    }
    for (name, frame, auth) in golden::vectors() {
        let bytes = if auth {
            frame.encode_with_key(Some(golden::KEY)).expect("encode")
        } else {
            frame.encode_with_key(None).expect("encode")
        };
        if dump_c {
            println!("    {{ \"{name}\", \"{}\" }},", hex(&bytes));
        } else {
            println!("(\"{name}\", \"{}\"),", hex(&bytes));
        }
    }
    if dump_c {
        println!("}};");
        println!(
            "static const int idcell_golden_count = {};",
            golden::vectors().len()
        );
        println!("#endif");
    }
}
