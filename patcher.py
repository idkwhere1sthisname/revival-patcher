# Copyright (c) 2026 idkwh
# 
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

from __future__ import print_function
import os
import requests
from Crypto.Cipher import AES
import libWiiPy
import libTWLPy
import shutil
import zipfile
import time
import sys
import ips
import colorama
from tkinter import filedialog
import json
import stat
from hashlib import sha256
import subprocess
from pathlib import Path
import platform
from PIL import Image, ImageTk
import tkinter as tk
import io
import ctypes
import contextlib

REGIONMAP           = {"EUR":"Europe","USA":"USA","JPN":"Japan","KOR":"Korea"}
CONSOLEMAP          = {"RVL":"Wii","TWL":"DSi"}
RVL_COMMON_KEY      = libWiiPy.title.get_common_key(0)
RVL_KOREAN_KEY      = libWiiPy.title.get_common_key(1)
CMPT_KEY            = libWiiPy.title.get_common_key(2)
TWL_COMMON_KEY      = libTWLPy.get_common_key(0)
REMOTE_CONFIG       = {}
APPLOADER           = None
ASSET_BASE          = "https://patcher.idkwhereisthis.name"
PLATFORM            = platform.system().lower()
SUPPORTED_PLATFORMS = ["windows"]

PREVIEW_WHITELIST   = []
WHITELIST_LOADED    = False

# magic
U8_MAGIC            = 0x55AA382D #U8
LZ10_DOL            = 0x11004C43
DCMPR_DOL           = 0x00000100
IPS_MAGIC           = 0x5041544348 #PATCH
APPLOADER_MAGIC     = 0x00000100
RGN_APPL_SEQ_NTSC   = 0x040280021002100028001702800210
RGN_APPL_SEQ_PAL    = 0x08028001E001E000280017028001E0
ERR_001_SEQ         = bytes.fromhex("C0460A4BFED0753C03F80028000000408200") # seek 1 byte forward for actual byte to change

DEPENDENCIES    = {}

VERSION         = "3.4"
FORE            = colorama.Fore
BACK            = colorama.Back

if getattr(sys,"frozen",False):
    DIR         = Path(sys.executable).parent
else:
    DIR         = Path(__file__).resolve().parent
TEMPDIR         = DIR/"temp"
PATCHDIR        = DIR/"patched"

INITIALWINTITLE = None

session = requests.Session()
session.verify = True
session.headers.update({
    "User-Agent": "-",
    "Accept": "*/*",
    "Connection": "keep-alive",
    "Accept-Language": "en-US;q=1.0, en;q=1.0, *;q=.0.0",
    "Accept-Encoding": "gzip;q=1.0, x-gzip;q=1.0, identity;q=0.9, *;q=0.5",
    "Accept-Charset": "UTF-8;q=1.0, *;q=0.0",
    "Referer": "urn:wiipatcher:requestcontent",
})

colorama.init(autoreset=True)

def _unix_path(path):
    path = str(path).replace("\\","/")
    return Path(path)
@contextlib.contextmanager
def __weird_random_numbers_fix():
    stdoutfd = os.dup(1)
    stderrfd = os.dup(2)
    try:
        with open(os.devnull,"w") as devnull:
            os.dup2(devnull.fileno(),1)
            os.dup2(devnull.fileno(),2)
            yield
    except OSError:
        pass
    finally:
        os.dup2(stdoutfd,1)
        os.dup2(stderrfd,2)
        os.close(stdoutfd)
        os.close(stderrfd)
def __saveconsoletitle():
    global INITIALWINTILE
    if PLATFORM == "windows":
        bfr = ctypes.create_unicode_buffer(1024)
        ctypes.windll.kernel32.GetConsoleTitleW(bfr,1024)
        INITIALWINTILE = bfr.value
    else:
        sys.stdout.write("\033[22;0t")
        sys.stdout.flush()
def setConsoleTitle(newTitle):
    if PLATFORM == "windows":
        ctypes.windll.kernel32.SetConsoleTitleW(str(newTitle))
    else:
        sys.stdout.write(f"\033]0;{newTitle}\007")
        sys.stdout.flush()
def ResetConsoleTitle():
    if PLATFORM == "windows":
        if INITIALWINTITLE is not None:
            ctypes.windll.kernel32.SetConsoleTitleW(str(INITIALWINTITLE))
    else:
        sys.stdout.write("\033[23;0t")
        sys.stdout.flush()
def bytereplace(file,old,new):
    with open(file,"rb") as f:
        data = f.read()
    data = data.replace(old,new)
    with open(file,"wb") as f:
        f.write(data)
def byteseek(file,offset,size):
    file = TEMPDIR/file
    with open(file,"rb") as f:
        f.seek(offset)
        return f.read(size)
def textfind(file,text,encoding="utf-8"):
    with open(file,"r",encoding=encoding) as f:
        return text in f.read()
def textreplace(file,old,new,encoding="utf-8"):
    print(f"Replacing text ({old}->{new} with encoding {encoding})...")
    finalfilepath = TEMPDIR/file
    with open(finalfilepath,"r",encoding=encoding) as f:
        data = f.read()
    data = data.replace(old,new)
    with open(finalfilepath,"w",encoding=encoding) as g:
        g.write(data)
def decompressDOL(path:Path,output="00000001.app",isDOL=True):
    if isDOL: print("Decompressing DOL...")
    else: print(f"Decompressing {path}...")
    path = TEMPDIR/path
    output = TEMPDIR/output
    kwargs = {}
    if PLATFORM == "windows":
        LZX = TEMPDIR/"LZX.exe"
        cmd = [LZX,"-d",path,output]
    else:
        path = _unix_path(path)
        output = _unix_path(output)
        if path.resolve() == output.resolve():
            output = path.with_name(path.name+".dcmpr")
        NSMBW_COMPRESS = str(TEMPDIR/"nsmbw-compress")
        cmd = [NSMBW_COMPRESS,"-x",str(path.relative_to(TEMPDIR)),"-o",str(output.relative_to(TEMPDIR))]
        kwargs["cwd"] = str(TEMPDIR)
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kwargs)
    if PLATFORM != "windows":
        path.unlink()
        shutil.move(str(output),str(path))

def compressDOL(path,method="LZ11",isDOL=True):
    if isDOL: print(f"Compressing DOL using {method}...")
    else: print(f"Compressing {path} using {method}...")
    cmd = "evb"
    path = TEMPDIR/path
    kwargs = {}
    if PLATFORM == "windows":
        LZX = TEMPDIR/"LZX.exe"
        if method == "LZ11":
            cmd = "evb"
        elif method == "WRAMBE":
            cmd = "ewb"
        elif method == "VRAMLE":
            cmd = "evl"
        elif method == "LZ40":
            cmd = "ewl"
        cmd = [LZX,f"-{cmd}",path,path]
    else:
        NSMBW_COMPRESS = TEMPDIR/"nsmbw-compress"
        path = _unix_path(path)
        output = path.with_name(path.name+".cmpr")
        cmd = [NSMBW_COMPRESS,"-t","lz",str(path.relative_to(TEMPDIR)),"-o",str(output.relative_to(TEMPDIR))]
        kwargs["cwd"] = str(TEMPDIR)
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kwargs)
    if PLATFORM != "windows":
        if not output.is_file():
            raise FileNotFoundError("Compression failed. Please try again")
        shutil.move(str(output),str(path))
def unpackWAD(path,out):
    print("Unpacking WAD...")
    finalpath = TEMPDIR/path
    finaldir = TEMPDIR/out
    finaldir.mkdir(parents=True,exist_ok=True)
    with open(finalpath,"rb") as f:
        wadbytes = f.read()
    wad = libWiiPy.title.WAD()
    wad.load(wadbytes)
    tmd = libWiiPy.title.TMD()
    tmd.load(wad.get_tmd_data())
    ticket = libWiiPy.title.Ticket()
    ticket.load(wad.get_ticket_data())
    tkey = ticket.get_title_key()
    titleId = ticket.title_id.hex().lower()
    ticketfile = finaldir/f"{titleId}.tik"
    tmdfile = finaldir/f"{titleId}.tmd"
    certfile = finaldir/f"{titleId}.cert"
    certdata = wad.get_cert_data()
    ticketdata = wad.get_ticket_data()
    tmddata = wad.get_tmd_data()
    imet = finaldir/"00000000.app"
    trailer = finaldir/f"{titleId}.footer"
    if ticketdata and not ticketfile.is_file():
        ticketfile.write_bytes(ticketdata)
    if tmddata and not tmdfile.is_file():
        tmdfile.write_bytes(tmddata)
    if certdata and not certfile.is_file():
        certfile.write_bytes(certdata)
    contentRegion = libWiiPy.title.ContentRegion()
    contentRegion.load(wad.get_content_data(),tmd.content_records)
    contents = contentRegion.get_contents(tkey)
    for record,content in zip(tmd.content_records,contents):
        contentId = record.content_id
        contentName = f"{contentId:08X}.app"
        outcontent = finaldir/contentName
        with open(outcontent,"wb") as f:
            f.write(content)
    if imet.is_file() and not trailer.is_file():
        shutil.copy2(imet,trailer)
def packWAD(path:Path,outwad:Path):
    print("Packing WAD...")
    path = TEMPDIR/path
    outwad = TEMPDIR/outwad
    title = libWiiPy.title.Title()
    tmds = list(path.glob("*.tmd"))
    if not tmds:
        raise FileNotFoundError("TMD file not found")
    tmd = tmds[0]
    titleId = tmd.stem.lower()
    tik = path/f"{titleId}.tik"
    cert = path/f"{titleId}.cert"
    trailer = path/f"{titleId}.footer"
    if not trailer.is_file():
        trailer = path/f"{titleId}.trailer"
    if not trailer.is_file():
        trailer = path/"00000000.app"
    if not trailer.is_file():
        raise TypeError("Banner file not found")
    for f in (tik,tmd):
        if not f.is_file():
            raise FileNotFoundError("Missing required file: %s"%(f))
    with open(tmd,"rb") as f:
        title.load_tmd(f.read())
    with open(tik,"rb") as f:
        title.load_ticket(f.read())
    with open(cert,"rb") as f:
        title.load_cert_chain(f.read())
    title.load_content_records()
    for record in title.tmd.content_records:
        contentId = record.content_id
        idx = record.index
        contentType = record.content_type
        contentIdFilename = f"{contentId:08X}.app"
        contentIdPath = path/contentIdFilename
        if not contentIdPath.is_file():
            raise FileNotFoundError("Missing content ID #%s"%(str(contentId)))
        with open(contentIdPath,"rb") as f:
            contentIdBytes = f.read()
        title.set_content(contentIdBytes,idx,contentId,contentType)
    wad = title.dump_wad()
    with open(outwad,"wb") as f:
        f.write(wad)
def FixTicketCommonKey(path:Path,KeyType:int=0x00): # 0x0: wii, 0x1: korea, 0x2: vwii
    if PLATFORM == "windows":
        path = TEMPDIR/path
    else:
        path = _unix_path(TEMPDIR/path)
    tiks = list(path.glob("*.tik"))
    if not tiks:
        raise FileNotFoundError("Ticket file not found")
    if len(tiks) > 1:
        raise FileExistsError("More than 1 tickets found")
    if not 0 <= KeyType <= 2:
        raise ValueError("Invalid common key index (%d)"%(KeyType))
    tik = tiks[0]
    with open(tik,"rb") as f:
        tikbytes = f.read()
    ticket = libWiiPy.title.Ticket()
    ticket.load(tikbytes)
    existingIndex = ticket.common_key_index
    if existingIndex == KeyType:
        return
    else:
        print("Changing common key index on ticket...")
        ticket.common_key_index = KeyType
    with open(tik,"wb") as f:
        f.write(ticket.dump())
def unpackU8(u8path,u8outputpath):
    print(f"Unpacking {u8path} archive...")
    finalu8path = TEMPDIR/u8path
    finaloutput = TEMPDIR/u8outputpath
    if not finalu8path.exists(): raise FileNotFoundError("U8 archive does not exist")
    with open(finalu8path,"rb") as f:
        magic = int.from_bytes(f.read(0x04),"big")
        if magic != U8_MAGIC: raise ValueError("File is not a U8 archive")
        f.seek(0x00)
        u8 = f.read()
    libWiiPy.archive.u8.extract_u8(u8,finaloutput)
def packU8(u8path,u8output): # never an IMET(?)
    print(f"Packing {u8path} archive...")
    u8path = TEMPDIR/u8path
    u8output = TEMPDIR/u8output
    if not u8path.exists(): raise FileNotFoundError("u8 archive does not exist")
    u8 = libWiiPy.archive.u8.pack_u8(u8path,False)
    with open(u8output,"wb") as f:
        f.write(u8)
def downloadIps(url,output,verify=True):
    output = TEMPDIR/output
    print(f"Downloading IPS from {url}...")
    res = session.get(url,verify=verify)
    res.raise_for_status()
    cnt = res.content
    if int.from_bytes(cnt[:5],"big") != IPS_MAGIC: raise ValueError("received IPS patch is invalid")
    with open(output,"wb") as f:
        f.write(cnt)
def dlfile(url,output,verify=True):
    output = TEMPDIR/output
    print(f"Downloading file from {url}...")
    res = session.get(url,verify=verify)
    res.raise_for_status()
    cnt = res.content
    with open(output,"wb") as f: f.write(cnt)
def applyIps(ipsPatchPath,originalFile,output="samefile"):
    outputprint = ""
    if outputprint == "samefile": outputprint = "to same file"
    else: outputprint = f"({output})"
    print(f"Applying IPS patch to {originalFile} {outputprint}")
    ipsPatchPath = TEMPDIR/ipsPatchPath
    originalFile = TEMPDIR/originalFile
    if output == "samefile":
        output = originalFile.with_name(originalFile.name+".patched")
    else:
        output = TEMPDIR/output
    with open(ipsPatchPath,"rb") as f:
        patch = ips.Patch.load(f.read())
    with open(originalFile,"rb") as old,open(output,"wb") as new:
        patch.apply(old,new)
    if output.name.endswith(".patched"):
        os.replace(output,originalFile)
def createout(infile,outfilename):
    infile = TEMPDIR/infile
    outfilename = PATCHDIR/outfilename
    if not PATCHDIR.is_dir(): PATCHDIR.mkdir(parents=True,exist_ok=True)
    if not infile.is_file(): raise FileNotFoundError("input file does not exist")
    shutil.move(infile,outfilename)
def rmdirSAFE(directory):
    print(f"Removing {directory}...")
    tgt = TEMPDIR/directory
    if not tgt.exists(): raise FileNotFoundError(f"Target does not exist ({tgt})")
    if not tgt.is_dir(): raise NotADirectoryError(f"Target is not a directory ({tgt})")
    shutil.rmtree(tgt)
def rmSAFE(file):
    print(f"Removing {file}...")
    tgt = TEMPDIR/file
    if not tgt.is_file(): raise FileNotFoundError(f"File does not exist: {tgt}")
    tgt.unlink()
def renameSAFE(file,newfilename):
    print(f"Renaming {file} to {newfilename}...")
    tgt = TEMPDIR/file
    if not tgt.exists(): raise FileNotFoundError(f"File not found: {tgt}")
    newtgt = tgt.parent/newfilename
    shutil.move(tgt,newtgt)
def seekandreplace(file,offset,size,new):
    file = TEMPDIR/file
    if isinstance(offset,str):
        offset = int(offset,16)
    new = bytes.fromhex(new)
    old = byteseek(file,offset,size)
    bytereplace(file,old,new)
def lz77decompr(file,output="samefile"):
    file = TEMPDIR/file
    if output == "samefile":
        output = file
        fmtprint = "the same file"
    else: 
        fmtprint = f"{output}"
    print(f"LZ77-Decompressing {file} to {fmtprint}...")
    LZ77 = TEMPDIR/"LZ77.exe"
    cmd = [LZ77,"-d",file,output]
    subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def lz77compr(file,output="samefile",algorithm="LZ10"):
    LZ77 = TEMPDIR/"LZ77.exe"
    file = TEMPDIR/file
    if algorithm == "LZ10":
        cmd = "evn"
    elif algorithm == "WRAMNRM":
        cmd = "ewn"
    elif algorithm == "VRAMFAST":
        cmd = "evf"
    elif algorithm == "WRAMFAST":
        cmd = "ewf"
    elif algorithm == "VRAMCUE":
        cmd = "evo"
    elif algorithm == "WRAMCUE":
        cmd = "ewo"
    if output == "samefile":
        fmtprint = "to the same file"
        output = file
    else:
        fmtprint = f"to {output}"
    print(f"LZ77-compressing {file} to {fmtprint}...")
    spcmd = [LZ77,f"-{cmd}",file,output]
    subprocess.run(spcmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def copyfile(path,output):
    path = TEMPDIR/path
    output = TEMPDIR/output
    print(f"Copying {path} to {output}...")
    if not path.exists(): raise FileNotFoundError(f"File does not exist ({path})")
    if output.exists(): raise FileExistsError(f"File already exists: {output}")
    shutil.copy2(path,output)
def fakesign(path,output="samefile"):
    title = libWiiPy.title.Title()
    print("Fakesigning WAD...")
    path = TEMPDIR/path
    if output == "samefile": output = path
    else: output = TEMPDIR/output
    if not path.is_file(): raise FileNotFoundError("File is not a WAD or it doesn't exist.")
    with open(path,"rb") as og: wad = og.read()
    title.load_wad(wad)
    title.fakesign()
    with open(output,"wb") as f: f.write(title.dump_wad())
    isFakesigned = title.get_is_fakesigned()
    if not isFakesigned: print("WARNING: WAD hasn't been fakesigned.")
    else: print("Success!")
def regionfree(path,output="samefile"):
    title = libWiiPy.title.Title()
    path = TEMPDIR/path
    print("Making WAD region free...")
    if output == "samefile": output = path
    else: output = TEMPDIR/output
    if not path.is_file(): raise FileNotFoundError("File doesn't exist.")
    with open(path,"rb") as og: wad = og.read()
    title.load_wad(wad)
    title.tmd.region = 0x03
    title.fakesign()
    isFakesigned = title.get_is_fakesigned()
    TmdRegion = title.tmd.region
    if not isFakesigned: print("WARNING: Something went wrong while trying to fakesign the WAD.")
    else: print("Successfully fakesigned WAD.")
    if TmdRegion != 0x03: print("WARNING: TMD region is unchanged (%d)."%(TmdRegion))
    else: print("Successfully made WAD region free (new region: %d)."%(TmdRegion))
    patchedwad = title.dump_wad()
    with open(output,"wb") as f: f.write(patchedwad)
def setAppLoader(AppLoader):
    global APPLOADER
    appltmp = TEMPDIR/AppLoader
    if not appltmp.is_file(): raise FileNotFoundError("File is not an AppLoader or it doesn't exist.")
    with open(appltmp,"rb") as f:
        f.seek(0x00)
        vfy = int.from_bytes(f.read(0x04),"big")
        if vfy != APPLOADER_MAGIC: raise ValueError("File is not an AppLoader")
    APPLOADER = appltmp
def clearError001(output="samefile"):
    if output == "samefile": output = APPLOADER
    else: output = TEMPDIR/output
    with open(APPLOADER,"rb") as f:
        data = bytearray(f.read())
    offset = data.find(ERR_001_SEQ)
    if offset == -1:
        print("WARNING: Error 001 sequence not found")
    else:
        print("Patching Error 001...")
        patchoffset = offset+len(ERR_001_SEQ)
        data[patchoffset] = 0x04
        with open(output,"wb") as f: f.write(data)
def unsetAppLoader():
    global APPLOADER
    APPLOADER = None

CLIENTALLOW     = {
    "applyIps": applyIps,
    "decompressDOL": decompressDOL,
    "compressDOL": compressDOL,
    "downloadIps": downloadIps,
    "unpackWAD": unpackWAD,
    "packWAD": packWAD,
    "unpackU8": unpackU8,
    "packU8": packU8,
    "lz77decompress": lz77decompr,
    "lz77compress": lz77compr,
    "byteseek": byteseek,
    "bytereplace": bytereplace,
    "textfind": textfind,
    "textreplace": textreplace,
    "rmdir": rmdirSAFE,
    "rename": renameSAFE,
    "sendoutput": createout,
    "rmSAFE": rmSAFE,
    "seekreplace": seekandreplace,
    "WADfakesign": fakesign,
    "WADregionfree": regionfree,
    "setAppLoader": setAppLoader,
    "removeError001InAppLoader": clearError001,
    "unsetAppLoader": unsetAppLoader,
    "downloadFile": dlfile,
    "copy": copyfile,
    "fixTicketCommonKey": FixTicketCommonKey,
    "setConsoleTitle": setConsoleTitle,
}

def __isheadless():
    if PLATFORM in ["windows","darwin"]:
        return False
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return True
    try:
        root = tk.Tk()
        root.withdraw()
        root.destroy()
        return False
    except tk.TclError:
        return True
def __showremoteimage(imageURL,scale=1.0,title="Preview",bg="#1e1e1e",faviconURL=None):
    global PREVIEW_WHITELIST, WHITELIST_LOADED
    if not WHITELIST_LOADED:
        raise TypeError("Whitelist not loaded.")
    if not any(imageURL.startswith(url) for url in PREVIEW_WHITELIST if url.strip()):
        raise ConnectionRefusedError(f"Preview URL not in whitelist")
    im = Image.open(io.BytesIO(session.get(imageURL,timeout=25).content))
    if scale != 1.0:
        im = im.resize((int(im.width*scale),int(im.height*scale)),Image.Resampling.LANCZOS)
    if PLATFORM == "windows":
        try:
            QualifiedAppID = f"Idkwh.Patcher.PreviewImage.{VERSION.replace('.','').replace(',','').replace(' ','')}"
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(QualifiedAppID)
        except Exception:
            pass
    root = tk.Tk()
    root.title(title)
    root.configure(bg=bg)
    root.resizable(False,False)
    img = ImageTk.PhotoImage(im,master=root)
    if faviconURL:
        rfavicon = session.get(faviconURL,timeout=10)
        if rfavicon.ok:
            TEMPDIR.mkdir(exist_ok=True,parents=True)
            tmpICON = TEMPDIR/"TmpIcon.ico"
            tmpPNG = TEMPDIR/"TmpIcon.png"
            if not tmpICON.is_file() or not tmpPNG.is_file():
                base = Image.open(io.BytesIO(rfavicon.content)).convert("RGBA")
                base.save(tmpICON,format="ICO",sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
                base.save(tmpPNG,format="PNG")
            if PLATFORM == "windows":
                root.iconbitmap(default=str(tmpICON))
            else:
                base_png = Image.open(tmpPNG).convert("RGBA")
                icons = [ImageTk.PhotoImage(base_png.resize((s,s),Image.Resampling.LANCZOS),master=root) for s in (16,32,64)]
                root.iconphoto(True,*icons)
                root._icon_hrefs = icons
                root.update_idletasks()
    lbl = tk.Label(root,image=img,bg=bg,bd=0)
    lbl.pack(padx=10,pady=10)
    lbl.image = img
    root.mainloop()

def __executecmd(stepsJSON):
    variables = {}
    for step in stepsJSON:
        cmdtype = step["type"]
        func = CLIENTALLOW[cmdtype]
        args = {}
        for k,v in step.items():
            if k in ("type","save"):
                continue
            if isinstance(v,str) and v.startswith("$"):
                args[k] = variables[v[1:]]
            else:
                args[k] = v
        result = func(**args)
        if "save" in step:
            variables[step["save"]] = result

def clearscreen():
    if PLATFORM == "windows":
        subprocess.run("cls",shell=True)
    else:
        subprocess.run("clear",shell=True)
def __getremoteitemsJSON():
    ret = session.get(f"{ASSET_BASE}/patch_list.json",timeout=10)
    ret.raise_for_status()
    return json.loads(ret.content.decode("utf-8"))
def __getsha256(file):
    hash = sha256()
    with open(file,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            hash.update(chunk)
    return hash.hexdigest()
def __openfileEx(filesha256,filetype=".wad",tkfileinfo="Installable Wii Channel"): # not yet implemented
    hasdisplay = not __isheadless()
    faviconURL = f"{ASSET_BASE}/favicon.ico"
    root = None
    if hasdisplay:
        root = tk.Tk()
        root.withdraw()
        root.resizable(True,True)
        root.attributes("-topmost",True)
        try:
            TEMPDIR.mkdir(exist_ok=True,parents=True)
            tmpICON = TEMPDIR/"TmpIcon.ico"
            tmpPNG = TEMPDIR/"TmpIcon.png"
            if not tmpICON.is_file() or not tmpPNG.is_file():
                r = session.get(faviconURL,timeout=5)
                r.raise_for_status()
                base = Image.open(io.BytesIO(r.content)).convert("RGBA")
                base.save(tmpICON,format="ICO",sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
                base.save(tmpPNG,format="PNG")
            if PLATFORM == "windows":
                root.iconbitmap(default=str(tmpICON))
            else:
                base_png = Image.open(tmpPNG).convert("RGBA")
                icons = [ImageTk.PhotoImage(base_png.resize((s,s),Image.Resampling.LANCZOS),master=root) for s in (16,32,64)]
                root.iconphoto(True,*icons)
                root._icon_ref = icons
                root.update_idletasks()
        except:
            pass
    while True:
        if hasdisplay:
            with __weird_random_numbers_fix():
                file = filedialog.askopenfilename(parent=root,filetypes=[(tkfileinfo,filetype)])
        else:
            file = input(f"Please select the {filetype.removeprefix('.').upper().strip()} file to continue (or press ENTER to cancel): ").strip().strip('"')
        if not file:
            while True:
                sel = input("\nNo file was selected.\nENTER: Try again\nE: Exit\n\nYour choice: ").lower().strip()
                if sel == "e":
                    Cleanup(printmessage=True)
                    sys.exit(0)
                elif sel == "":
                    break
                else:
                    print("\nInvalid choice. Please press ENTER to retry or E to exit.")
                    time.sleep(2.0)
            continue
        if (not hasdisplay) and (not Path(file).exists()):
            print(f"\nThe file could not be found:\n{file}\nPlease check the file path and try again.")
            continue
        recvsha256 = __getsha256(file)
        if recvsha256.lower() == filesha256.lower():
            print("\nFile verified successfully! The checksum matches...")
            time.sleep(0.5)
            return file
        print("\nThe selected file doesn't appear to be the correct one.")
        print(f"Expected checksum: {filesha256.upper()}")
        print(f"Received checksum: {filesha256.upper()}")
        print("Please make sure you've selected the correct file and that it hasn't been damaged.")
def __beginpatch(console,stepsJSON,regions,titleName,fileSHA256,version=0,titleId=None,titleInfo=None,filetype=".wad",tkfileinfo="Installable Wii Channel",providedoriginalfile=False,title=None,description=None,previewURL=None,previewbg="#000000",previewScale=0.5):
    clearscreen()
    hasdisplay = not __isheadless()
    console = str(console).strip().lower()
    if (title or titleName) or description or previewURL:
        header = title or titleName
        if previewURL and WHITELIST_LOADED:
            canpreview = (WHITELIST_LOADED and previewURL and hasdisplay)
            iconURL = f"{ASSET_BASE}/favicon.ico"
            while True:
                print("="*60)
                print(f"{header:^60}")
                print("="*60)
                if description:
                    print(f"\nDescription: {description}\n")
                else:
                    print(f"\n(No description)\n")
                if canpreview:
                    choice = input("ENTER: Continue...\nP: Preview (opens in an external window)\n\nYour choice: ").strip().lower()
                    if choice == 'p':
                        __showremoteimage(previewURL,scale=previewScale,bg=previewbg,faviconURL=iconURL)
                        clearscreen()
                    elif choice == "":
                        break
                    else:
                        print("Please select an option from the list.")
                        time.sleep(2.00)
                        clearscreen()
                else:
                    choice = input("ENTER: Continue...\n\nYour choice: ").lower().strip()
                    if choice == "":
                        break
                    else:
                        print("Please select an option from the list.")
                        time.sleep(2.00)
                        clearscreen()
        else:
            print("="*60)
            print(f"{header:^60}")
            print("="*60)
            if description:
                print(f"\nDescription: {description}\n")
            else:
                print("\nNo description is available for this revival.\n")
            input("ENTER: Continue...\n\nYour choice: ")
    while True:
        clearscreen()
        print("="*60)
        print(f"{'Select your region':^60}")
        print("="*60)
        print("\nPlease select the target region.\n")
        available = list(stepsJSON.keys())
        for i,rgn in enumerate(available,1):
            print(f"{i}: {REGIONMAP.get(rgn,rgn)}")
        try:
            sel = int(input("\nYour choice: "))
            if 1 <= sel <= len(available): break
            print("Invalid choice.")
            time.sleep(1.0)
        except ValueError:
            print("Please enter a valid number.")
            time.sleep(1.0)
    region = available[sel-1]
    if isinstance(fileSHA256,dict):
        if region not in fileSHA256:
            raise ValueError(f"No SHA256 hash found for region: {region}")
        regionSHA256 = fileSHA256[region]
    else:
        regionSHA256 = fileSHA256
    if titleInfo is not None:
        print(titleInfo%regionSHA256)
    else:
        print("Please provide a %s for %s.\n(SHA256: %s)"%(filetype.strip(".").upper(),titleName,regionSHA256))
    file = __openfileEx(regionSHA256,filetype,tkfileinfo)
    TEMPDIR.mkdir(parents=True,exist_ok=True)
    totmp = TEMPDIR/f"original.{filetype.strip('.').lower()}"
    shutil.copy2(file,totmp)
    filteredseq = stepsJSON[region]
    __executecmd(filteredseq)
# unused for now
def __getconfig():
    URL = f"{ASSET_BASE}/config.json"
    ret = session.get(URL)
    ret.raise_for_status()
    return ret.json()

def _fixreadonly(func,path:Path):
    try:
        path.chmod(stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except Exception:
        pass

def Cleanup(patchdir=False,printmessage=False):
    if printmessage:
        print("\nCleaning up...")
    _rmdir = PATCHDIR if patchdir else TEMPDIR
    if _rmdir.exists() and _rmdir.is_dir():
        shutil.rmtree(_rmdir,onerror=_fixreadonly)
def SetRemoteConfig():
    global REMOTE_CONFIG
    REMOTE_CONFIG = __getconfig()
def DownloadRemoteDependencies():
    TEMPDIR.mkdir(parents=True, exist_ok=True)
    for name, url in DEPENDENCIES.items():
        print(f"Downloading {name}...")
        ext = os.path.splitext(url.split("?")[0])[1].lstrip(".")
        filename = f"{name}.{ext}" if ext else f"{name}"
        path = TEMPDIR/filename
        if path.exists():
            continue
        response = session.get(url,stream=True)
        response.raise_for_status()
        with open(path, "wb") as f:
            for c in response.iter_content(chunk_size=8192):
                f.write(c)
        if ext == "zip":
            print(f"Extracting {name}...")
            with zipfile.ZipFile(path, "r") as z:
                z.extractall(TEMPDIR)
            path.unlink()
def SetRemoteDependencies():
    global DEPENDENCIES, SUPPORTED_PLATFORMS
    response = session.get(f"{ASSET_BASE}/dependencies.json")
    response.raise_for_status()
    resp = response.json()
    SUPPORTED_PLATFORMS = resp.get("supported",{})
    if PLATFORM not in SUPPORTED_PLATFORMS:
        clearscreen()
        print("Sorry! Your OS isn't supported at this time")
        print("Please check back later. (%s)"%(PLATFORM.capitalize()))
        sys.exit(-1)
    DEPENDENCIES = resp.get(PLATFORM)
def LoadWhiteList():
    global WHITELIST_LOADED, PREVIEW_WHITELIST
    if WHITELIST_LOADED:
        return PREVIEW_WHITELIST
    url = f"{ASSET_BASE}/preview_filter.ini"
    r = session.get(url,timeout=15)
    r.raise_for_status()
    ContentType = r.headers.get("Content-Type","").lower()
    if not any(ContentType.startswith(CntType) for CntType in ["application/x-www-form-urlencoded","text/plain"]):
        raise TypeError("Error while fetching image preview whitelist... Please try again later")
    PREVIEW_WHITELIST = [l.strip() for l in r.text.splitlines() if l.strip() and not l.strip().startswith(("#",";"))]
    WHITELIST_LOADED = True
    return PREVIEW_WHITELIST
def DrawMenu():
    SetRemoteConfig()
    SetRemoteDependencies()
    DownloadRemoteDependencies()
    if not __isheadless():
        try:
            LoadWhiteList()
        except:
            pass
    opt = __getremoteitemsJSON()
    clearscreen()
    while True:
        clearscreen()
        print("="*60)
        print(f"{'Available Revivals':^60}")
        print("="*60)
        print("\nWelcome! Please select an option.\n")
        for v in opt:
            print(f"{v['index']}: {v['title']}")
        try:
            sel = int(input("\nYour choice: "))
            if 1 <= sel <= len(opt):
                break
            print("Please select a number from the list.")
            time.sleep(1)
        except ValueError:
            print("Please enter a valid number.")
            time.sleep(1)
    selection = opt[sel-1]
    return __beginpatch(selection["console"],selection["steps"],selection["regions"],selection["title"],selection["fileSHA256"],selection["version"],selection["titleId"],selection["titleAdditionalInfo"],selection["filetype"],selection["tkdescription"],selection["originalfileavailable"],title=selection["title"],description=selection["description"],previewURL=selection["preview"],previewbg=selection["previewbg"],previewScale=selection["previewScale"])
def CheckVersion():
    r = session.get(f"{ASSET_BASE}/version.txt",timeout=5)
    serverversion = r.text
    if not r.headers.get("Content-Type","").startswith("text/plain"):
        return -1
    else:
        return serverversion
def main():
    clearscreen()
    print("Checking if you're on the latest version...")
    versiononserver = CheckVersion()
    latest = versiononserver == VERSION
    url = "https://github.com/idkwhere1sthisname/revival-patcher/releases/latest"
    if type(versiononserver) == int:
        while True:
            clearscreen()
            print("Could not get latest version from server.")
            print(f"{FORE.RED}You might be on an older version!{FORE.RESET}")
            print(f"{FORE.GREEN}You can update by downloading the latest release from\n{url}{FORE.RESET}")
            input("or press ENTER to continue with this (maybe) outdated version...")
            break
    else:
        if not latest:
            while True:
                print(f"{FORE.GREEN}A new update is available!{FORE.RESET}")
                print(f"Current version: {FORE.RED}{VERSION}{FORE.RESET}")
                print(f"New version: {FORE.GREEN}{versiononserver}{FORE.RESET}")
                print(f"You can find an updated version at {url}")
                input("Press ENTER to continue with this outdated version or CTRL+C to exit")
                break
        elif latest:
            print("You are on the latest version!")
        else:
            while True:
                clearscreen()
                print("Could not get latest version from server.")
                print(f"{FORE.RED}You might be on an older version!{FORE.RESET}")
                print(f"{FORE.GREEN}You can update by downloading the latest release from {url}{FORE.RESET}")
                input("or press ENTER to continue with this (maybe) outdated version...")
                break
    if PATCHDIR.is_dir():
        ret = None
        while ret not in ["y","n"]:
            clearscreen()
            print("Patched files directory exists.")
            print("To avoid clutter, it is recommended to delete it.")
            print("Do so now? (Y/N)")
            ret = input("Your choice: ").strip().lower()
            if ret not in ["y","n"]:
                print("Invalid input.")
                time.sleep(2.00)
        if ret == "y":
            Cleanup(patchdir=True,printmessage=True)
    DrawMenu()
    Cleanup(printmessage=True)
    print("All done!")
    print("You can find your patched file in %s"%(str(PATCHDIR)))
    input("Press ENTER to exit.")
    return 0
if __name__ == "__main__":
    __saveconsoletitle()
    try:
        main()
    except KeyboardInterrupt:
        Cleanup(printmessage=True)
        print("Exiting...")
    except ValueError as e:
        print(f"Either a server or client error has occurred. Please try again later.\nDetails: {e}")
        Cleanup(printmessage=True)
    except FileNotFoundError as e:
        print(f"An error has occurred. Please try again.\nDetails:{e}")
        Cleanup()
    except requests.HTTPError as e:
        print(f"Either a network or server error has occurred.\nPlease check your internet connection and try again.\nDetails: {e}")
        Cleanup()
    except requests.ConnectionError:
        print(f"Either a network or server error has occurred.\nPlease check your internet connection and try again.")
        Cleanup()
    except requests.JSONDecodeError as e:
        print(f"A server error has occurred. Please try again later.\nDetails: {e}")
        Cleanup()
    except TypeError as e:
        print(f"A server error has occurred. Please try again later.\nDetails: {e}")
        Cleanup()
    except KeyError as e:
        print(f"A server error has occurred.\nWait a while and try again later. ({e})")
        Cleanup()
    except Exception as e:
        print(f"An error has occurred.\nDetails: {e}")
        Cleanup()
    finally:
        ResetConsoleTitle()
