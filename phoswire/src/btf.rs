//! Just enough of a BTF reader to find where a field sits in a kernel struct.
//!
//! Rust eBPF programs cannot yet use CO-RE relocations for kernel structs,
//! so instead of compiling offsets in (which would tie the object to one
//! kernel build) the daemon looks them up in `/sys/kernel/btf/vmlinux` at
//! start and hands them to the programs through a map.
//!
//! Format: https://docs.kernel.org/bpf/btf.html

use anyhow::{Context as _, Result, anyhow, bail};

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

struct Member {
    name_off: u32,
    type_id: u32,
    /// In bits.
    offset: u32,
}

struct Type {
    name_off: u32,
    kind: u32,
    /// For modifiers and typedefs: the type referred to.
    type_ref: u32,
    members: Vec<Member>,
}

pub struct Btf {
    types: Vec<Type>, // index = type id; 0 is void
    strings: Vec<u8>,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(at..at + 2).context("truncated BTF")?.try_into()?))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(at..at + 4).context("truncated BTF")?.try_into()?))
}

impl Btf {
    pub fn load_kernel() -> Result<Btf> {
        let data = std::fs::read("/sys/kernel/btf/vmlinux")
            .context("reading /sys/kernel/btf/vmlinux (kernel built without BTF?)")?;
        Btf::parse(&data)
    }

    pub fn parse(b: &[u8]) -> Result<Btf> {
        if u16_at(b, 0)? != 0xeb9f {
            bail!("not little-endian BTF");
        }
        let hdr_len = u32_at(b, 4)? as usize;
        let type_off = u32_at(b, 8)? as usize;
        let type_len = u32_at(b, 12)? as usize;
        let str_off = u32_at(b, 16)? as usize;
        let str_len = u32_at(b, 20)? as usize;
        let types_bytes = b.get(hdr_len + type_off..hdr_len + type_off + type_len).context("bad type section")?;
        let strings = b.get(hdr_len + str_off..hdr_len + str_off + str_len).context("bad string section")?.to_vec();

        let mut types = vec![Type { name_off: 0, kind: 0, type_ref: 0, members: vec![] }];
        let mut at = 0;
        while at < types_bytes.len() {
            let name_off = u32_at(types_bytes, at)?;
            let info = u32_at(types_bytes, at + 4)?;
            let size_or_type = u32_at(types_bytes, at + 8)?;
            at += 12;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let kind_flag = info >> 31 == 1;
            let mut members = Vec::new();
            let extra = match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT
                | KIND_FUNC | KIND_FLOAT | KIND_TYPE_TAG => 0,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION => {
                    for i in 0..vlen {
                        let m = at + i * 12;
                        let raw = u32_at(types_bytes, m + 8)?;
                        members.push(Member {
                            name_off: u32_at(types_bytes, m)?,
                            type_id: u32_at(types_bytes, m + 4)?,
                            // With kind_flag, the top 8 bits hold a bitfield size.
                            offset: if kind_flag { raw & 0x00ff_ffff } else { raw },
                        });
                    }
                    vlen * 12
                }
                KIND_ENUM | KIND_FUNC_PROTO => vlen * 8,
                KIND_DATASEC | KIND_ENUM64 => vlen * 12,
                other => bail!("unknown BTF kind {other}; this parser needs updating for this kernel"),
            };
            at += extra;
            types.push(Type { name_off, kind, type_ref: size_or_type, members });
        }
        Ok(Btf { types, strings })
    }

    fn name(&self, off: u32) -> &str {
        let s = &self.strings[off as usize..];
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        std::str::from_utf8(&s[..end]).unwrap_or("")
    }

    /// Skips typedefs and const/volatile/restrict/type tags.
    fn resolve(&self, mut id: u32) -> u32 {
        for _ in 0..32 {
            let t = &self.types[id as usize];
            match t.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => id = t.type_ref,
                _ => break,
            }
        }
        id
    }

    /// Byte offset of `field` in `struct name`, looking through anonymous
    /// structs and unions (many kernel structs wrap fields in them).
    pub fn field_offset(&self, name: &str, field: &str) -> Result<u64> {
        let id = self
            .types
            .iter()
            .position(|t| t.kind == KIND_STRUCT && !t.members.is_empty() && self.name(t.name_off) == name)
            .ok_or_else(|| anyhow!("struct {name} not found in kernel BTF"))?;
        self.find(id as u32, field)
            .map(|bits| bits / 8)
            .ok_or_else(|| anyhow!("field {name}.{field} not found in kernel BTF"))
    }

    fn find(&self, id: u32, field: &str) -> Option<u64> {
        let t = &self.types[id as usize];
        for m in &t.members {
            if m.name_off == 0 {
                let inner = self.resolve(m.type_id);
                if matches!(self.types[inner as usize].kind, KIND_STRUCT | KIND_UNION)
                    && let Some(off) = self.find(inner, field)
                {
                    return Some(m.offset as u64 + off);
                }
            } else if self.name(m.name_off) == field {
                return Some(m.offset as u64);
            }
        }
        None
    }
}
