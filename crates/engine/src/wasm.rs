use crate::{Input, RuleFile, RulePack, VERSION, analyze, compile};
use js_sys::{Function, Reflect};
use report::{Hashes, Report};
use serde::Deserialize;
use std::panic::{self, PanicHookInfo};
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
struct KnownHashes {
    md5: String,
    sha1: String,
    sha256: String,
}

#[wasm_bindgen(start)]
fn start() -> Result<(), JsValue> {
    panic::set_hook(Box::new(report_crash));
    run_constructors()
}

fn run_constructors() -> Result<(), JsValue> {
    let constructors = Reflect::get(&wasm_bindgen::exports(), &"__wasm_call_ctors".into())?;
    constructors
        .dyn_into::<Function>()?
        .call0(&JsValue::UNDEFINED)?;
    Ok(())
}

fn report_crash(crash: &PanicHookInfo) {
    wasm_bindgen::throw_str(&format!("engine crashed: {crash}"));
}

/// An engine with one rule pack. A call to `analyze` throws only when the
/// engine crashed or was called wrongly; discard the worker in both cases.
#[wasm_bindgen]
pub struct Engine {
    rules: RulePack,
}

#[wasm_bindgen]
impl Engine {
    #[wasm_bindgen(constructor)]
    pub fn new(pack: &[u8], catalog: &[u8]) -> Result<Engine, JsError> {
        let rules = RulePack::load(pack, catalog)?;
        Ok(Self { rules })
    }

    pub fn analyze(
        &self,
        name: &str,
        bytes: &[u8],
        #[wasm_bindgen(js_name = hashesJson)] hashes_json: &str,
        #[wasm_bindgen(js_name = onStage, unchecked_param_type = "(reportJson: string) => void")]
        on_stage: &Function,
    ) -> Result<String, JsError> {
        let known: KnownHashes = serde_json::from_str(hashes_json)?;
        let input = Input {
            name,
            bytes,
            hashes: Hashes {
                md5: known.md5,
                sha1: known.sha1,
                sha256: known.sha256,
                ..Hashes::default()
            },
        };
        let report = analyze(input, Some(&self.rules), &mut |report| {
            if let Err(thrown) = on_stage.call1(&JsValue::NULL, &to_json(report).into()) {
                wasm_bindgen::throw_val(thrown);
            }
        });
        Ok(to_json(&report))
    }
}

#[wasm_bindgen(js_name = engineVersion)]
pub fn engine_version() -> String {
    VERSION.to_owned()
}

#[wasm_bindgen]
pub struct CompiledRules {
    pack: Vec<u8>,
    rejected: String,
}

#[wasm_bindgen]
impl CompiledRules {
    pub fn pack(&self) -> Vec<u8> {
        self.pack.clone()
    }

    pub fn rejected(&self) -> String {
        self.rejected.clone()
    }
}

#[wasm_bindgen(js_name = compileRules)]
pub fn compile_rules(
    #[wasm_bindgen(js_name = filesJson)] files_json: &str,
) -> Result<CompiledRules, JsError> {
    let files: Vec<RuleFile> = serde_json::from_str(files_json)?;
    let compiled = compile(&files)?;
    Ok(CompiledRules {
        pack: compiled.pack,
        rejected: serde_json::to_string(&compiled.rejected)?,
    })
}

fn to_json(report: &Report) -> String {
    match serde_json::to_string(report) {
        Ok(json) => json,
        Err(error) => wasm_bindgen::throw_str(&format!("the report can't be written: {error}")),
    }
}
