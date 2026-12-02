use std::io::{self, Read};
use std::vec::Vec;

use tc_asn1::DecodingOptions;
use tc_asn1::io::{Asn1OctetReader, Asn1Reader};

use crate::io::{Asn1PeekRead, Asn1PeekReader};

// 一層 schema 的狀態
struct Frame {
    step: u8,
}

pub struct ReaderContext<R: Asn1PeekRead> {
    reader: R,
    frames: Vec<Frame>,
    failed: bool,
}

impl<R: Read> ReaderContext<Asn1PeekReader<Asn1Reader<R>>> {
    pub fn from_read(inner: R, options: DecodingOptions) -> Self {
        Self::new(Asn1PeekReader::new(Asn1Reader::new(inner, options)))
    }
}

impl<R: Asn1PeekRead> ReaderContext<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            frames: Vec::new(),
            failed: false,
        }
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    pub(super) fn depth(&self) -> usize {
        self.frames.len()
    }

    pub(super) fn reader(&mut self) -> &mut R {
        &mut self.reader
    }

    pub(super) fn push(&mut self, step: u8) {
        self.frames.push(Frame { step });
    }

    pub(super) fn pop(&mut self) {
        self.frames.pop();
    }

    // depth 這層必須在頂端：裡面借出的 reader 還沒 end 就不行
    pub(super) fn step(&self, depth: usize) -> io::Result<u8> {
        if self.failed {
            return Err(io::Error::other("an earlier read failed"));
        }
        if self.frames.len() != depth + 1 {
            return Err(misuse("end the inner reader first"));
        }
        Ok(self.frames[depth].step)
    }

    pub(super) fn set_step(&mut self, depth: usize, step: u8) {
        self.frames[depth].step = step;
    }

    pub(super) fn octet_reader(&mut self, tag: &[u8]) -> io::Result<Asn1OctetReader<'_, R>> {
        match Asn1OctetReader::new(&mut self.reader, tag) {
            Ok(octets) => Ok(octets),
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }

    // 底層讀取出錯後，整個 context 停用
    pub(super) fn check<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

// root 擁有 context，sub 借用 context
pub(super) enum ContextRef<'a, R: Asn1PeekRead> {
    Owned(ReaderContext<R>),
    Borrowed(&'a mut ReaderContext<R>),
}

impl<R: Asn1PeekRead> ContextRef<'_, R> {
    pub(super) fn get(&mut self) -> &mut ReaderContext<R> {
        match self {
            Self::Owned(ctx) => ctx,
            Self::Borrowed(ctx) => ctx,
        }
    }

    pub(super) fn into_owned(self) -> Option<ReaderContext<R>> {
        match self {
            Self::Owned(ctx) => Some(ctx),
            Self::Borrowed(_) => None,
        }
    }
}

pub(super) fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
