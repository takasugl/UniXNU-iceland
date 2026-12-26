// SPDX-License-Identifier: GPL-2.0-or-later
// OPD2513 native landscape startup picker. Text is typeset locally by CoreText.
import AppKit
import CoreText
let W=3392, H=2400
let space=CGColorSpace(name: CGColorSpace.sRGB)!
let g=CGContext(data:nil,width:W,height:H,bitsPerComponent:8,bytesPerRow:W*4,space:space,bitmapInfo:CGImageAlphaInfo.premultipliedLast.rawValue)!
g.translateBy(x:0,y:CGFloat(H))
g.scaleBy(x:1,y:-1)
g.setAllowsAntialiasing(true)
g.setLineJoin(.round);g.setLineCap(.round)
func rgb(_ v:Int,_ a:CGFloat=1)->CGColor {
    return CGColor(colorSpace:space,components:[CGFloat(v>>16&255)/255,CGFloat(v>>8&255)/255,CGFloat(v&255)/255,a])!
}
func paint(_ path:CGPath,_ col:CGColor) {g.addPath(path);g.setFillColor(col);g.fillPath()}
func stroke(_ path:CGPath,_ c:CGColor,_ w:CGFloat){
    g.setLineWidth(w);g.addPath(path);g.setStrokeColor(c);g.strokePath()
}
func lines(_ x:CGFloat,_ y:CGFloat,_ pts:[CGFloat],_ c:CGColor,_ w:CGFloat) {
    let p=CGMutablePath();p.move(to:.init(x:x,y:y))
    for i in stride(from:0,to:pts.count,by:2){p.addLine(to:.init(x:pts[i],y:pts[i+1]))}
    stroke(p,c,w)
}
func rr(_ x:CGFloat,_ y:CGFloat,_ w:CGFloat,_ h:CGFloat,_ r:CGFloat)->CGPath {
    CGPath(roundedRect:CGRect(x:x,y:y,width:w,height:h),cornerWidth:r,cornerHeight:r,transform:nil)
}
func disc(_ x:CGFloat,_ y:CGFloat,_ r:CGFloat)->CGPath{
    CGPath(ellipseIn:CGRect(x:x-r,y:y-r,width:r*2,height:r*2),transform:nil)
}
func grad(_ path:CGPath, _ colors:[Int],_ top:CGFloat,_ bottom:CGFloat) {
    let m=CGGradient(colorsSpace:space,colors:colors.map{rgb($0)} as CFArray,locations:nil)!
    g.saveGState();g.addPath(path);g.clip()
    g.drawLinearGradient(m,start:.init(x:0,y:top),end:.init(x:0,y:bottom),options:[.drawsBeforeStartLocation,.drawsAfterEndLocation])
    g.restoreGState()
}
func local(_ x:CGFloat,_ y:CGFloat,_ run:()->Void){
    g.saveGState();g.translateBy(x:x,y:y);run();g.restoreGState()
}
func label(_ text:String,_ x:CGFloat,_ y:CGFloat,_ size:CGFloat,_ weight:NSFont.Weight,_ col:Int,_ spacing:CGFloat=0){
    let f=NSFont.systemFont(ofSize:size,weight:weight)
    let t=NSAttributedString(string:text,attributes:[.font:f,.foregroundColor:NSColor(cgColor:rgb(col))!,.kern:spacing])
    let line=CTLineCreateWithAttributedString(t)
    let b=CTLineGetBoundsWithOptions(line,[.useGlyphPathBounds])
    local(x,y) {g.scaleBy(x:1,y:-1);g.textMatrix = .identity
        g.textPosition = .init(x:(-b.midX).rounded(),y:(-b.midY).rounded());CTLineDraw(line,g)}
}
func tile(_ r:CGFloat)->CGPath {
    let p=CGMutablePath()
    p.move(to:.init(x:0,y:-r))
    for j in 0..<4 {
        let a=CGFloat(j)*CGFloat.pi/2
        func xy(_ x:CGFloat,_ y:CGFloat)->CGPoint {CGPoint(x:r*(x*cos(a)-y*sin(a)),y:r*(y*cos(a)+x*sin(a)))}
        p.addLine(to:xy(0.33,-1))
        p.addCurve(to:xy(0.89,-0.89),control1:xy(0.65,-1),control2:xy(0.79,-0.99))
        p.addCurve(to:xy(1,-0.33),control1:xy(0.99,-0.79),control2:xy(1,-0.65))
        p.addLine(to:xy(1,0))
    }
    p.closeSubpath();return p
}
func apple(){
    let f=CTFontCreateWithName("Helvetica" as CFString,300,nil)
    var code:UniChar=0xf8ff, glyph:CGGlyph=0
    precondition(CTFontGetGlyphsForCharacters(f,&code,&glyph,1) && glyph != 0)
    let path=CTFontCreatePathForGlyph(f,glyph,nil)!
    let b=path.boundingBoxOfPath, z=238/b.height
    local(0,-8) {g.scaleBy(x:z,y:-z);g.translateBy(x:-b.midX,y:-b.midY)
        paint(path,rgb(0xffffff))}
}
func fillIcon(_ shades:[Int],_ run:()->Void) {
    let shell=tile(214)
    grad(shell,shades,-215,215)
    g.saveGState();g.addPath(shell);g.clip();run();g.restoreGState()
    stroke(shell,rgb(0xffffff,0.28),3)
}
func wave(_ from:CGFloat,_ a:CGFloat,_ b:CGFloat,_ to:CGFloat,_ colors:[Int]){
    let p=CGMutablePath();p.move(to:.init(x:-218,y:from))
    p.addCurve(to:.init(x:218,y:to),control1:.init(x:-55,y:a),control2:.init(x:80,y:b))
    p.addLine(to:.init(x:218,y:230));p.addLine(to:.init(x:-218,y:230));p.closeSubpath()
    grad(p,colors,min(from,to),216)
}
grad(rr(0,0,3392,2400,0),[0x05070d,0x0d1524,0x101827,0x080e19,0x030509],0,2400)
// CoreGraphics may dither a 1-D gradient across columns. Make each row
// identical so moving the focus is lossless, including in empty corners.
g.flush()
let pixels=g.data!.assumingMemoryBound(to:UInt32.self)
for row in 0..<H {
    let colour=pixels[row*W]
    for col in 1..<W { pixels[row*W+col]=colour }
}
let white=rgb(0xffffff)
label("选择启动系统",1696,450,102,.semibold,0xf6f8ff,2)
let x:[CGFloat]=[616,1336,2056,2776]
let cy:CGFloat=1030
// The focus outline and the arrow occupy disjoint strips. The picker swaps
// these strips between columns, leaving icons and labels untouched.
local(x[0],cy) {
    stroke(rr(-280,-280,560,560,136),rgb(0x6aacff,0.08),35)
    stroke(rr(-280,-280,560,560,136),rgb(0x78b9ff,0.19),19)
    stroke(rr(-280,-280,560,560,136),rgb(0x98caff),8)
}
local(x[0],cy) {
    fillIcon([0x6ee6ff,0x1687fc,0x0346cf]){
        wave(-166,-133,105,14,[0x079bff,0x1351ed,0x2828c7])
        wave(56,105,-116,-80,[0x39c7ff,0x1558ef,0x3326bf])
        wave(188,60,134,5,[0x4044de,0x7840eb])
        apple()
    }
}
local(x[1],cy) {
    fillIcon([0xc3ffde,0x53eaa6,0x20c585]){
        let dark=rgb(0x073730)
        lines(-65,-44,[-99,-102],dark,12)
        lines(65,-44,[99,-102],dark,12)
        let head=CGMutablePath()
        head.move(to:.init(x:-145,y:86))
        head.addCurve(to:.init(x:0,y:-62),control1:.init(x:-145,y:5),control2:.init(x:-83,y:-62))
        head.addCurve(to:.init(x:145,y:86),control1:.init(x:83,y:-62),control2:.init(x:145,y:5))
        head.closeSubpath()
        paint(head,dark); for m:CGFloat in [-60,60] {paint(disc(m,26,13),rgb(0x80f3be))}
    }
}
local(x[2],cy) {
    fillIcon([0xd8e1ed,0x929cac,0x788495]){
        grad(tile(194),[0x38404c,0x14181e,0x080a0e],-194,194)
        stroke(tile(194),rgb(0x0b0e15,0.75),4)
        lines(-97,-66,[-21,0,-97,66],white,26)
        lines(10,72,[99,72],rgb(0x79c5ff),23)
    }
}
local(x[3],cy) {
    fillIcon([0xffc460,0xff8d28,0xf55c14]){
        // An open-jaw wrench tilted to match the other three pictograms.
        g.rotate(by:CGFloat.pi/4)
        let wrench=CGMutablePath()
        wrench.move(to:.init(x:-33,y:-139))
        wrench.addCurve(to:.init(x:-29,y:1),control1:.init(x:-96,y:-108),control2:.init(x:-88,y:-25))
        wrench.addLine(to:.init(x:-33,y:112))
        wrench.addCurve(to:.init(x:33,y:112),control1:.init(x:-34,y:158),control2:.init(x:34,y:158))
        wrench.addLine(to:.init(x:29,y:1))
        wrench.addCurve(to:.init(x:33,y:-139),control1:.init(x:88,y:-25),control2:.init(x:96,y:-108))
        wrench.addLine(to:.init(x:33,y:-73))
        wrench.addLine(to:.init(x:0,y:-51))
        wrench.addLine(to:.init(x:-33,y:-73))
        wrench.closeSubpath()
        wrench.addPath(disc(0,112,13))
        g.addPath(wrench)
        g.setFillColor(white)
        g.fillPath(using:.evenOdd)
    }
}
for (i,s) in ["macOS 27.3","Android","Bootloader","维护中心"].enumerated(){
    label(s,x[i],1430,72,.medium,0xf7f9ff)
}
local(x[0],1615) {
    paint(disc(0,0,57),rgb(0xecf3ff))
    lines(0,24,[0,-24],rgb(0x131b27),8)
    lines(-23,-2,[0,-25,23,-2],rgb(0x131b27),8)
}
label("5 秒后自动启动 macOS",1696,1910,49,.regular,0xb3c2d9,0.4)
let muted=rgb(0xb1bed1)
local(1696,2205) {
    for i:CGFloat in [-408,-328] {stroke(rr(i-32,-30,64,60,16),muted,4);lines(i-12,0,[i+12,0],muted,4.5)}
    lines(-328,-12,[-328,12],muted,4.5)
    label("音量键选择",-140,0,47,.regular,0xc0c9d8)
    lines(30,-22,[30,22],rgb(0x3c4555),3)
    let b=CGMutablePath();b.addArc(center:.init(x:155,y:2),radius:27,startAngle:-0.92,endAngle:4.06,clockwise:false)
    stroke(b,muted,5);lines(155,-32,[155,0],muted,5)
    label("电源键确认",343,0,47,.regular,0xc0c9d8)
}
let image=NSBitmapImageRep(cgImage:g.makeImage()!)
try image.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:CommandLine.arguments[1]))
