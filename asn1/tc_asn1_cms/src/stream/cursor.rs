use std::io;

use tc_asn1::io::{Asn1OctetReader, Asn1Read, Asn1Tag};
use tc_asn1::{Asn1Any, Asn1Error, Decode, DecodeContent, DecodingContext};

#[derive(Clone, Copy)]
pub(super) struct Field {
    tags: &'static [u8],
    optional: bool,
}

impl Field {
    pub(super) const fn required(tags: &'static [u8]) -> Self {
        Self {
            tags,
            optional: false,
        }
    }

    pub(super) const fn optional(tags: &'static [u8]) -> Self {
        Self {
            tags,
            optional: true,
        }
    }
}

pub(super) fn unexpected_tag() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Asn1Error::UnexpectedTag)
}

fn missing_field() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "missing required CMS field")
}

pub(super) struct Cursor<'a, T: Asn1Read> {
    reader: Option<&'a mut T>,
    octets: Option<Asn1OctetReader<'a, T>>,
    octet_wrapper: bool,
    schema: &'static [Field],
    pending: Option<Asn1Tag>,
    ended: bool,
    set_open: bool,
    set_items: usize,
    step: usize,
}

impl<'a, T: Asn1Read> Cursor<'a, T> {
    pub(super) fn new(reader: &'a mut T, schema: &'static [Field]) -> io::Result<Self> {
        let tag = reader.read_header()?.ok_or(io::ErrorKind::UnexpectedEof)?;
        if tag.as_bytes() != [0x30] {
            return Err(unexpected_tag());
        }
        reader.read_len()?;
        Ok(Self {
            reader: Some(reader),
            octets: None,
            octet_wrapper: false,
            schema,
            pending: None,
            ended: false,
            set_open: false,
            set_items: 0,
            step: 0,
        })
    }

    pub(super) fn reader(&mut self) -> io::Result<&mut T> {
        self.reader
            .as_deref_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CMS reader unavailable"))
    }

    fn take_reader(&mut self) -> io::Result<&'a mut T> {
        self.reader
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CMS reader unavailable"))
    }

    pub(super) fn restore(&mut self, reader: &'a mut T) {
        self.reader = Some(reader);
    }

    pub(super) fn end_level(&mut self) -> io::Result<()> {
        if self.reader()?.read_header()?.is_some() {
            return Err(unexpected_tag());
        }
        Ok(())
    }

    fn field(&mut self) -> io::Result<Option<Asn1Tag>> {
        if self.pending.is_none() && !self.ended {
            self.pending = self.reader()?.read_header()?;
            self.ended = self.pending.is_none();
        }
        let field = self.schema[self.step];
        if let Some(tag) = &self.pending {
            if tag.as_bytes().len() == 1 && field.tags.contains(&tag.as_bytes()[0]) {
                return Ok(self.pending.take());
            }
            if !field.optional {
                return Err(unexpected_tag());
            }
        } else if !field.optional {
            return Err(missing_field());
        }
        Ok(None)
    }

    fn drain_octets(&mut self) -> io::Result<()> {
        if let Some(octets) = self.octets.take() {
            self.reader = Some(octets.finish()?);
            if self.octet_wrapper {
                self.end_level()?;
            }
        }
        Ok(())
    }

    pub(super) fn seek(&mut self, step: usize) -> io::Result<()> {
        if step < self.step {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CMS field was already read",
            ));
        }
        self.drain_octets()?;
        while self.step < step {
            if self.set_open {
                while self.set_header()?.is_some() {}
                self.set_open = false;
            } else {
                self.field()?;
            }
            self.step += 1;
        }
        Ok(())
    }

    pub(super) fn header(&mut self, step: usize) -> io::Result<Option<Asn1Tag>> {
        self.seek(step)?;
        let field = self.field()?;
        self.step += 1;
        Ok(field)
    }

    pub(super) fn value<V: Decode>(&mut self, step: usize) -> io::Result<V> {
        let tag = self.header(step)?.ok_or_else(missing_field)?;
        self.reader()?.read_value_with_header(&tag)
    }

    pub(super) fn optional<V: Decode>(&mut self, step: usize) -> io::Result<Option<V>> {
        self.header(step)?
            .map(|tag| self.reader()?.read_value_with_header(&tag))
            .transpose()
    }

    pub(super) fn implicit<V: DecodeContent>(&mut self, step: usize) -> io::Result<Option<V>> {
        let Some(tag) = self.header(step)? else {
            return Ok(None);
        };
        let reader = self.reader()?;
        let value: Asn1Any = reader.read_value_with_header(&tag)?;
        V::decode_content(
            value.as_ref().value(),
            &mut DecodingContext::new(reader.options().clone()),
        )
        .map(Some)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub(super) fn set_present(&mut self, step: usize) -> io::Result<bool> {
        self.seek(step)?;
        if self.set_open {
            return Ok(true);
        }
        if let Some(tag) = self.field()? {
            self.pending = Some(tag);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn set_header(&mut self) -> io::Result<Option<Asn1Tag>> {
        let tag = self.reader()?.read_header()?;
        if tag.is_some() {
            if self.set_items == self.reader()?.options().max_children() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    Asn1Error::ChildrenExceeded,
                ));
            }
            self.set_items += 1;
        }
        Ok(tag)
    }

    pub(super) fn next<V: Decode>(&mut self, step: usize) -> io::Result<Option<V>> {
        self.seek(step)?;
        if !self.set_open {
            if self.field()?.is_none() {
                self.step += 1;
                return Ok(None);
            }
            self.reader()?.read_len()?;
            self.set_open = true;
            self.set_items = 0;
        }
        match self.set_header()? {
            Some(tag) => self.reader()?.read_value_with_header(&tag).map(Some),
            None => {
                self.set_open = false;
                self.step += 1;
                Ok(None)
            }
        }
    }

    pub(super) fn child(&mut self, step: usize, schema: &'static [Field]) -> io::Result<Self> {
        self.header(step)?.ok_or_else(missing_field)?;
        let reader = self.take_reader()?;
        reader.read_len()?;
        Ok(Self {
            reader: Some(reader),
            octets: None,
            octet_wrapper: false,
            schema,
            pending: None,
            ended: false,
            set_open: false,
            set_items: 0,
            step: 0,
        })
    }

    pub(super) fn octets(
        &mut self,
        step: usize,
        tag: &[u8],
        explicit: bool,
    ) -> io::Result<Option<&mut Asn1OctetReader<'a, T>>> {
        let Some(mut header) = self.header(step)? else {
            return Ok(None);
        };
        let reader = self.take_reader()?;
        if explicit {
            reader.read_len()?;
            header = reader.read_header()?.ok_or(io::ErrorKind::UnexpectedEof)?;
        }
        self.octets = Some(Asn1OctetReader::with_header(reader, &header, tag)?);
        self.octet_wrapper = explicit;
        Ok(self.octets.as_mut())
    }

    pub(super) fn finish(mut self) -> io::Result<&'a mut T> {
        self.seek(self.schema.len())?;
        if self.pending.is_some() {
            return Err(unexpected_tag());
        }
        if !self.ended {
            self.end_level()?;
        }
        self.take_reader()
    }
}
