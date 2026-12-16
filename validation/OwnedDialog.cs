// Only resolves the application frame and common item dialogs in a new QA process.
// No keyboard, pointer, active window, user desktop images or other processes.
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
namespace Nexora.Validation {
    public static class OwnedDialog {
        private delegate bool WindowVisitor(IntPtr h, IntPtr param);
        [DllImport("user32.dll")] private static extern bool EnumThreadWindows(int tid, WindowVisitor visitor, IntPtr param);
        [DllImport("user32.dll")] private static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetClassNameW(IntPtr h, StringBuilder cls, int size);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr h, StringBuilder name, int size);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] private static extern IntPtr GetDlgItem(IntPtr h, int id);
        [DllImport("user32.dll")] private static extern int GetDlgCtrlID(IntPtr h);
        [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr h);
        [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr h);
        [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr h, WindowVisitor visitor, IntPtr param);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr w, string value, uint mode, uint ms, out IntPtr result);
        [DllImport("user32.dll")] private static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr w, IntPtr param, uint mode, uint ms, out IntPtr result);
        [DllImport("user32.dll")] private static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr param);
        private static IntPtr Button(Process app, IntPtr h, string title, int id){
            if((id != 1 && id != 2) || !Matches(app,h,title))return IntPtr.Zero;
            var item=GetDlgItem(h,id);
            if(item == IntPtr.Zero || GetWindowThreadProcessId(item,out int p)==0 || p!=app.Id || !IsWindowVisible(item))return IntPtr.Zero;
            var cls=new StringBuilder(160);
            if(GetClassNameW(item,cls,160)==0 || cls.ToString()!="Button")return IntPtr.Zero;
            return item;
        }
        public static string Choose(Process app,IntPtr h,string title,string value) {
            bool cancel=String.IsNullOrEmpty(value);
            IntPtr button=Button(app,h,title,cancel?2:1);
            if(button==IntPtr.Zero || !IsWindowEnabled(button))return "";
            string field="cancel";
            if(!cancel) {
                if(!System.IO.Path.IsPathFullyQualified(value) || value.StartsWith(@"\") || value.IndexOfAny(new char[]{'\r','\n','\0'})>=0)
                    throw new ArgumentException("Expected a single, fully qualified local fixture path.");
                var ids=new StringBuilder();
                IntPtr edit=IntPtr.Zero;
                EnumChildWindows(h,(child,arg)=>{
                    var cls=new StringBuilder(160);
                    if(GetWindowThreadProcessId(child,out int p)==0 || p!=app.Id || !IsWindowVisible(child) || !IsWindowEnabled(child))return true;
                    if(GetClassNameW(child,cls,160)>0 && cls.ToString()=="Edit"){
                        int id=GetDlgCtrlID(child);
                        ids.Append(id).Append(' ');
                        if(id==1148 || id==1152 || id==1001){
                            if(edit!=IntPtr.Zero){edit=IntPtr.Zero;return false;}
                            edit=child;
                        }
                    }
                    return true;
                },IntPtr.Zero);
                if(edit==IntPtr.Zero)return "edit-ids "+ids;
                if(!Matches(app,h,title))return "";
                field="edit "+GetDlgCtrlID(edit);
                var parent=GetParent(edit);
                if(GetWindowThreadProcessId(parent,out int p)==0 || p!=app.Id)return "";
                var parentName=new StringBuilder(160);
                GetClassNameW(parent,parentName,160);
                field+="/"+parentName+" "+GetDlgCtrlID(parent);
                // Editing the selection causes the common item dialog to
                // update its selected item even when a name was prefilled.
                if(SendMessageTimeoutW(edit,0x00B1,IntPtr.Zero,new IntPtr(-1),0x22,2000,out _)==IntPtr.Zero ||
                   SendMessageTimeoutW(edit,0x00C2,IntPtr.Zero,value,0x22,2000,out _)==IntPtr.Zero)
                    throw new InvalidOperationException("File name was not accepted.");
                System.Threading.Thread.Sleep(240);
            }
            if(Button(app,h,title,cancel?2:1)!=button || !IsWindowEnabled(button))return "";
            // BM_CLICK simulates the button down/up pair in this window only.
            if(!PostMessageW(button,0x00F5,IntPtr.Zero,IntPtr.Zero))throw new InvalidOperationException("Cannot choose the item.");
            return field;
        }
        public static bool Matches(Process app, IntPtr h, string title) {
            if(app.HasExited || GetWindowThreadProcessId(h, out int p) == 0 || p != app.Id || !IsWindowVisible(h)) return false;
            var text = new StringBuilder(160);
            if(GetClassNameW(h, text, 160) == 0 || text.ToString() != "#32770") return false;
            text.Clear();
            return GetWindowTextW(h, text, 160) > 0 && text.ToString() == title;
        }
        // Process.MainWindowHandle can be the winit event target.
        public static IntPtr Frame(Process app) {
            app.Refresh();
            if(app.HasExited) return IntPtr.Zero;
            IntPtr hit=IntPtr.Zero;
            foreach(ProcessThread thread in app.Threads) {
                EnumThreadWindows(thread.Id,(h,param) => {
                    if(GetWindowThreadProcessId(h,out int p)==0 || p!=app.Id || !IsWindowVisible(h)) return true;
                    var name=new StringBuilder(160);
                    if(GetWindowTextW(h,name,160)==0 || name.ToString()!="Nexora")return true;
                    hit=h;
                    return false;
                },IntPtr.Zero);
                if(hit!=IntPtr.Zero) break;
            }
            return hit;
        }
        public static bool RequestClose(Process app) {
            var h=Frame(app);
            if(h==IntPtr.Zero || app.HasExited || GetWindowThreadProcessId(h,out int pid)==0 || pid!=app.Id)return false;
            return PostMessageW(h,0x0010,IntPtr.Zero,IntPtr.Zero);
        }
        public static IntPtr Find(Process app, string title) {
            app.Refresh();
            if(app.HasExited) return IntPtr.Zero;
            IntPtr hit = IntPtr.Zero;
            foreach(ProcessThread thread in app.Threads) {
                EnumThreadWindows(thread.Id,(h,param) => {
                    if(!Matches(app,h,title)) return true;
                    hit = h;
                    return false;
                },IntPtr.Zero);
                if(hit != IntPtr.Zero) break;
            }
            return hit;
        }
    }
}
