# Wave-5 parity: XPath injection.

def bad(doc, name)
  # ruleid: aise.ruby.xpathi.tainted-expression
  doc.xpath("//user[@name='#{name}']")
end

def ok(doc)
  # ok: aise.ruby.xpathi.tainted-expression
  doc.xpath("//user[@name='alice']")
end
